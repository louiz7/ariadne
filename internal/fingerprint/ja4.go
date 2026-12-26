package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxTLSRecordPayload = 16384
	tlsRecordHeaderLen  = 5
	tlsContentHandshake = 0x16
	tlsHandshakeHello   = 0x01
	peekDeadline        = 3 * time.Second
)

// ClientHelloInfo holds passive TLS ClientHello telemetry extracted prior to handshake termination.
type ClientHelloInfo struct {
	JA4         string        `json:"ja4,omitempty"`
	TLSVersion  string        `json:"tls_version,omitempty"`
	SNI         string        `json:"sni,omitempty"`
	ALPN        string        `json:"alpn,omitempty"`
	CipherCount int           `json:"cipher_count,omitempty"`
	ExtCount    int           `json:"ext_count,omitempty"`
	PeekLatency time.Duration `json:"-"`
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff))
}

func tlsVersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

func alpnCode(alpn string) string {
	if len(alpn) == 0 {
		return "00"
	}
	first := alpn[0]
	last := alpn[len(alpn)-1]
	isAlnum := func(b byte) bool {
		return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
	}
	if !isAlnum(first) || !isAlnum(last) {
		hx := hex.EncodeToString([]byte{first, last})
		return string([]byte{hx[0], hx[len(hx)-1]})
	}
	return string([]byte{first, last})
}

func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func clamp99(n int) int {
	if n > 99 {
		return 99
	}
	if n < 0 {
		return 0
	}
	return n
}

// ParseClientHello parses a raw TLS ClientHello record (starting with the 5-byte TLS record header)
// and computes its JA4 fingerprint per the FoxIO JA4 specification.
func ParseClientHello(record []byte) (ClientHelloInfo, error) {
	if len(record) < tlsRecordHeaderLen+4 {
		return ClientHelloInfo{}, errors.New("record too short")
	}
	if record[0] != tlsContentHandshake {
		return ClientHelloInfo{}, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recLen < 4 || recLen > maxTLSRecordPayload || len(record) < tlsRecordHeaderLen+recLen {
		return ClientHelloInfo{}, errors.New("invalid TLS record length")
	}
	hs := record[tlsRecordHeaderLen : tlsRecordHeaderLen+recLen]
	if hs[0] != tlsHandshakeHello {
		return ClientHelloInfo{}, errors.New("not a ClientHello handshake message")
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 38 || len(hs) < 4+hsLen {
		return ClientHelloInfo{}, errors.New("truncated ClientHello body")
	}
	body := hs[4 : 4+hsLen]
	pos := 0

	legacyVer := binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 2 + 32 // version + 32-byte random

	if pos >= len(body) {
		return ClientHelloInfo{}, errors.New("missing session id length")
	}
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos+2 > len(body) {
		return ClientHelloInfo{}, errors.New("missing cipher suites")
	}

	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if cipherLen%2 != 0 || pos+cipherLen > len(body) {
		return ClientHelloInfo{}, errors.New("invalid cipher suites length")
	}
	var ciphers []uint16
	for i := 0; i < cipherLen; i += 2 {
		c := binary.BigEndian.Uint16(body[pos+i : pos+i+2])
		if !isGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	pos += cipherLen

	if pos >= len(body) {
		return ClientHelloInfo{}, errors.New("missing compression methods")
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos > len(body) {
		return ClientHelloInfo{}, errors.New("invalid compression methods length")
	}

	var (
		sni           string
		firstALPN     string
		highestVer    uint16
		totalNonGreaseExt int
		hashExts      []uint16
		sigAlgs       []uint16
	)

	if pos+2 <= len(body) {
		extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if pos+extTotalLen > len(body) {
			return ClientHelloInfo{}, errors.New("invalid extensions length")
		}
		extEnd := pos + extTotalLen
		for pos+4 <= extEnd {
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > extEnd {
				return ClientHelloInfo{}, errors.New("truncated extension")
			}
			extData := body[pos : pos+extLen]
			pos += extLen

			if isGREASE(extType) {
				continue
			}
			totalNonGreaseExt++

			switch extType {
			case 0x0000: // SNI
				sni = parseSNI(extData)
			case 0x0010: // ALPN
				firstALPN = parseFirstALPN(extData)
			case 0x002b: // supported_versions
				if len(extData) >= 3 {
					listLen := int(extData[0])
					for i := 1; i+1 < len(extData) && i < 1+listLen; i += 2 {
						v := binary.BigEndian.Uint16(extData[i : i+2])
						if !isGREASE(v) && v > highestVer {
							highestVer = v
						}
					}
				}
				hashExts = append(hashExts, extType)
			case 0x000d: // signature_algorithms
				if len(extData) >= 2 {
					listLen := int(binary.BigEndian.Uint16(extData[0:2]))
					for i := 2; i+1 < len(extData) && i < 2+listLen; i += 2 {
						alg := binary.BigEndian.Uint16(extData[i : i+2])
						if !isGREASE(alg) {
							sigAlgs = append(sigAlgs, alg)
						}
					}
				}
				hashExts = append(hashExts, extType)
			default:
				hashExts = append(hashExts, extType)
			}
		}
	}

	ver := legacyVer
	if highestVer != 0 {
		ver = highestVer
	}
	verStr := tlsVersionCode(ver)

	sniChar := "i"
	if sni != "" && net.ParseIP(sni) == nil {
		sniChar = "d"
	}

	partA := fmt.Sprintf("t%s%s%02d%02d%s",
		verStr,
		sniChar,
		clamp99(len(ciphers)),
		clamp99(totalNonGreaseExt),
		alpnCode(firstALPN),
	)

	sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
	cipherStrs := make([]string, len(ciphers))
	for i, c := range ciphers {
		cipherStrs[i] = fmt.Sprintf("%04x", c)
	}
	partB := hash12(strings.Join(cipherStrs, ","))

	sort.Slice(hashExts, func(i, j int) bool { return hashExts[i] < hashExts[j] })
	extStrs := make([]string, len(hashExts))
	for i, e := range hashExts {
		extStrs[i] = fmt.Sprintf("%04x", e)
	}
	extInput := strings.Join(extStrs, ",")
	if len(sigAlgs) > 0 {
		sigStrs := make([]string, len(sigAlgs))
		for i, s := range sigAlgs {
			sigStrs[i] = fmt.Sprintf("%04x", s)
		}
		extInput = extInput + "_" + strings.Join(sigStrs, ",")
	}
	partC := hash12(extInput)

	return ClientHelloInfo{
		JA4:         partA + "_" + partB + "_" + partC,
		TLSVersion:  verStr,
		SNI:         sni,
		ALPN:        firstALPN,
		CipherCount: len(ciphers),
		ExtCount:    totalNonGreaseExt,
	}, nil
}

func parseSNI(data []byte) string {
	if len(data) < 5 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen+2 > len(data) {
		return ""
	}
	pos := 2
	for pos+3 <= 2+listLen {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > 2+listLen {
			return ""
		}
		if nameType == 0x00 && nameLen > 0 && nameLen <= 253 {
			return string(data[pos : pos+nameLen])
		}
		pos += nameLen
	}
	return ""
}

func parseFirstALPN(data []byte) string {
	if len(data) < 3 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen+2 > len(data) {
		return ""
	}
	protoLen := int(data[2])
	if protoLen == 0 || 3+protoLen > 2+listLen {
		return ""
	}
	return string(data[3 : 3+protoLen])
}

// PeekConn replays initial bytes read for passive ClientHello inspection before TLS termination.
type PeekConn struct {
	net.Conn
	buf  *bytes.Reader
	info ClientHelloInfo
	mu   sync.Mutex
}

// ClientHello returns the passively captured ClientHelloInfo for this connection.
func (c *PeekConn) ClientHello() ClientHelloInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.info
}

func (c *PeekConn) Read(p []byte) (int, error) {
	if c.buf != nil && c.buf.Len() > 0 {
		return c.buf.Read(p)
	}
	return c.Conn.Read(p)
}

// CaptureClientHello peeks a single TLS ClientHello record without consuming it from the stream.
// If the stream is not TLS or exceeds bounds, the peeked bytes are still replayed transparently.
func CaptureClientHello(raw net.Conn) *PeekConn {
	start := time.Now()
	_ = raw.SetReadDeadline(start.Add(peekDeadline))
	defer func() { _ = raw.SetReadDeadline(time.Time{}) }()

	var captured bytes.Buffer
	header := make([]byte, tlsRecordHeaderLen)
	n, err := io.ReadFull(raw, header)
	if n > 0 {
		captured.Write(header[:n])
	}
	pc := &PeekConn{Conn: raw}
	if err != nil || header[0] != tlsContentHandshake {
		pc.buf = bytes.NewReader(captured.Bytes())
		return pc
	}
	recLen := int(binary.BigEndian.Uint16(header[3:5]))
	if recLen <= 0 || recLen > maxTLSRecordPayload {
		pc.buf = bytes.NewReader(captured.Bytes())
		return pc
	}
	payload := make([]byte, recLen)
	n2, err2 := io.ReadFull(raw, payload)
	if n2 > 0 {
		captured.Write(payload[:n2])
	}
	if err2 == nil {
		if info, perr := ParseClientHello(captured.Bytes()); perr == nil {
			info.PeekLatency = time.Since(start)
			pc.info = info
		}
	}
	pc.buf = bytes.NewReader(captured.Bytes())
	return pc
}

// JA4Listener wraps a TCP listener so each accepted connection captures its JA4 ClientHello
// before handing the replayable PeekConn to tls.NewListener / http.Server.
type JA4Listener struct {
	net.Listener
}

// Accept returns a *PeekConn whose ClientHello is captured asynchronously on first read?
// To avoid head-of-line blocking in Accept(), capture happens lazily on the first Read().
type lazyPeekConn struct {
	net.Conn
	once sync.Once
	buf  *bytes.Reader
	mu   sync.RWMutex
	info ClientHelloInfo
}

func (c *lazyPeekConn) ensureCaptured() {
	c.once.Do(func() {
		pc := CaptureClientHello(c.Conn)
		c.buf = pc.buf
		c.mu.Lock()
		c.info = pc.info
		c.mu.Unlock()
	})
}

// ClientHello returns the captured JA4 metadata (available once TLS handshake has read ClientHello).
func (c *lazyPeekConn) ClientHello() ClientHelloInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.info
}

func (c *lazyPeekConn) Read(p []byte) (int, error) {
	c.ensureCaptured()
	if c.buf != nil && c.buf.Len() > 0 {
		return c.buf.Read(p)
	}
	return c.Conn.Read(p)
}

// Accept accepts a connection and wraps it with lazy, non-blocking ClientHello capture.
func (l *JA4Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &lazyPeekConn{Conn: c}, nil
}

// ClientHelloProvider is implemented by connections carrying passive JA4 metadata.
type ClientHelloProvider interface {
	ClientHello() ClientHelloInfo
}

// ExtractClientHello unwraps nested net.Conn wrappers (e.g. *tls.Conn) to retrieve ClientHelloInfo.
func ExtractClientHello(c net.Conn) ClientHelloInfo {
	for c != nil {
		if p, ok := c.(ClientHelloProvider); ok {
			return p.ClientHello()
		}
		type netConner interface{ NetConn() net.Conn }
		if nc, ok := c.(netConner); ok {
			next := nc.NetConn()
			if next == c {
				break
			}
			c = next
			continue
		}
		break
	}
	return ClientHelloInfo{}
}
