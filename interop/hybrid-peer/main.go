// SPDX-License-Identifier: GPL-3.0-or-later
// Independent loopback peer for the Rust hybrid_probe example.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/quic-go/quic-go"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// The client checks this after the handshake. No private material leaves Go.
func reply(stream io.ReadWriter, state tls.ConnectionState) {
	var msg [5]byte
	if _, err := io.ReadFull(stream, msg[:1]); err != nil {
		return
	}
	binary.BigEndian.PutUint16(msg[1:], state.Version)
	binary.BigEndian.PutUint16(msg[3:], uint16(state.CurveID))
	if _, err := stream.Write(msg[:]); err != nil {
		return
	}
	// Wait for acknowledgement so a QUIC close cannot overtake the response.
	_, _ = io.ReadFull(stream, msg[:1])
}

func serve(ctx context.Context, cfg *tls.Config) string {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err)
	go func() {
		for {
			raw, err := tcp.Accept()
			check(err)
			go func() {
				c := tls.Server(raw, cfg)
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if c.HandshakeContext(ctx) == nil {
					reply(c, c.ConnectionState())
					// Let the client send close_notify before closing TCP.
					// Dropping unread data can cause a reset on Windows.
					var end [1]byte
					_, _ = c.Read(end[:])
				}
			}()
		}
	}()
	if cfg.MaxVersion == tls.VersionTLS13 {
		qcfg := cfg.Clone()
		qcfg.NextProtos = []string{"hybrid-probe"}
		listener, err := quic.ListenAddr(tcp.Addr().String(), qcfg, nil)
		check(err)
		go func() {
			for {
				c, err := listener.Accept(ctx)
				if ctx.Err() != nil {
					return
				}
				check(err)
				go func() {
					defer c.CloseWithError(0, "")
					limit, cancel := context.WithTimeout(ctx, 5*time.Second)
					defer cancel()
					s, err := c.AcceptStream(limit)
					if err != nil {
						return
					}
					_ = s.SetDeadline(time.Now().Add(5 * time.Second))
					reply(s, c.ConnectionState().TLS)
				}()
			}
		}()
	}
	return tcp.Addr().String()
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: hybrid-peer <fresh certificate path>")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	check(err)
	f, err := os.OpenFile(os.Args[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(err)
	_, err = f.Write(der)
	check(err)
	check(f.Close())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	for _, p := range []struct {
		name    string
		groups  []tls.CurveID
		version uint16
	}{
		{"hybrid", []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13},
		{"classic", []tls.CurveID{tls.X25519}, tls.VersionTLS13},
		{"mixed", []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.VersionTLS13},
		{"tls12", []tls.CurveID{tls.X25519}, tls.VersionTLS12},
	} {
		cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			MinVersion: p.version, MaxVersion: p.version, CurvePreferences: p.groups, SessionTicketsDisabled: true}
		fmt.Println(p.name, serve(ctx, cfg))
	}
	<-ctx.Done()
}
