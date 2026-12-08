package inspect

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"log"
	"strings"
	"testing"
)

func TestApplyECHDoesNotLogPrivateKey(t *testing.T) {
	var buf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() {
		log.SetOutput(origOut)
	})

	rawKey := []byte("super-secret-ech-private-key")
	rawCfg := []byte("public-ech-config")
	keyB64 := base64.StdEncoding.EncodeToString(rawKey)
	cfgB64 := base64.StdEncoding.EncodeToString(rawCfg)

	s := New(Options{
		ECHEnabled: true,
		ECHKey:     keyB64,
		ECHConfig:  cfgB64,
	})

	conf := &tls.Config{}
	if err := s.applyECH(conf); err != nil {
		t.Fatalf("applyECH() error = %v", err)
	}

	logged := buf.String()
	if strings.Contains(logged, keyB64) {
		t.Fatalf("log output leaked ECH private key: %q", logged)
	}
	if !strings.Contains(logged, "ECH Enabled: true") {
		t.Fatalf("log output missing ECH Enabled message: %q", logged)
	}
	if !strings.Contains(logged, cfgB64) {
		t.Fatalf("log output missing ECH Config: %q", logged)
	}

	if len(conf.EncryptedClientHelloKeys) != 1 {
		t.Fatalf("len(EncryptedClientHelloKeys) = %d, want 1", len(conf.EncryptedClientHelloKeys))
	}
	if !bytes.Equal(conf.EncryptedClientHelloKeys[0].PrivateKey, rawKey) {
		t.Fatalf("PrivateKey = %q, want %q", conf.EncryptedClientHelloKeys[0].PrivateKey, rawKey)
	}
	if !bytes.Equal(conf.EncryptedClientHelloKeys[0].Config, rawCfg) {
		t.Fatalf("Config = %q, want %q", conf.EncryptedClientHelloKeys[0].Config, rawCfg)
	}
}
