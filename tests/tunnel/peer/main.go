// peer - WireGuard-Gegenstelle fuer die Tunnel-Tests (nur CI, wird nie ausgeliefert). Laeuft ganz im eigenen Prozess
// (wireguard-go mit netstack): kein Adapter, keine Adminrechte, keine Aenderung am Netz des Rechners.
//
//	peer genkey                                            zwei Zeilen: privater, oeffentlicher Schluessel (Base64)
//	peer serve <port> <privat> <oeffentlich> <adresse> <erlaubt>
//
// serve beantwortet HTTP auf <adresse>:80 mit "wgas-peer"; <erlaubt> ist das Netz des Tunnels (z. B. 10.215.0.2/32).
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func toHex(key string) string {
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		log.Fatalf("kein Schluessel: %q", key)
	}
	return hex.EncodeToString(raw)
}

func genkey() {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(key.Bytes()))
	fmt.Println(base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
}

func serve(port, private, public, address, allowed string) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		log.Fatal(err)
	}
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1420)
	if err != nil {
		log.Fatal(err)
	}
	// Nicht NewDefaultBind: dessen Empfang endet unter Windows, sobald der Tunnel einmal weg ist (WSAECONNRESET).
	dev := device.NewDevice(tun, conn.NewStdNetBind(), device.NewLogger(device.LogLevelVerbose, "peer: "))
	config := fmt.Sprintf("private_key=%s\nlisten_port=%s\npublic_key=%s\nallowed_ip=%s\n", toHex(private), port, toHex(public), allowed)
	if err := dev.IpcSet(config); err != nil {
		log.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		log.Fatal(err)
	}
	listener, err := stack.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("bereit")
	log.Fatal(http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "wgas-peer") })))
}

func main() {
	switch {
	case len(os.Args) == 2 && os.Args[1] == "genkey":
		genkey()
	case len(os.Args) == 7 && os.Args[1] == "serve":
		serve(os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6])
	default:
		log.Fatal("Aufruf: peer genkey | peer serve <port> <privat> <oeffentlich> <adresse> <erlaubt>")
	}
}
