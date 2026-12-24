package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jumpserver-dev/sdk-go/model"
	"github.com/jumpserver-dev/sdk-go/service"
)

const (
	testTokenSecret = "token-secret"
	testAssetSecret = "asset-secret"
	testOTP         = "246810"
)

func newTestSigner(t *testing.T) gossh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// startTestAsset runs an SSH server that asks for the password and the OTP in two
// rounds, as sshd with pam_google_authenticator does. It counts rejected logins.
func startTestAsset(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	rejected := &atomic.Int32{}
	conf := &gossh.ServerConfig{KeyboardInteractiveCallback: func(_ gossh.ConnMetadata,
		ask gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
		for _, step := range [][2]string{{"Password: ", testAssetSecret}, {"Verification code: ", testOTP}} {
			answers, err := ask("", "", []string{step[0]}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) != 1 || answers[0] != step[1] {
				rejected.Add(1)
				return nil, errors.New("rejected")
			}
		}
		return nil, nil
	}}
	conf.AddHostKey(newTestSigner(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if c, _, reqs, err := gossh.NewServerConn(conn, conf); err == nil {
					go gossh.DiscardRequests(reqs)
					_ = c.Wait()
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, rejected
}

// startTestKoko serves the token login path of koko in front of the asset.
func startTestKoko(t *testing.T, assetPort int) string {
	t.Helper()
	token := &model.ConnectToken{Value: testTokenSecret, Protocol: model.ProtocolSFTP}
	token.User.ID = "user"
	token.Asset.Address = "127.0.0.1"
	token.Asset.Protocols = []model.Protocol{{Name: model.ProtocolSFTP, Port: assetPort}}
	token.Account.Username = "halo"
	token.Account.Secret = testAssetSecret
	token.Account.SecretType.Value = "password"
	login := SSHPasswordAndPublicKeyAuth(&service.JMService{})
	srv := &ssh.Server{
		HostSigners: []ssh.Signer{newTestSigner(t)},
		PasswordHandler: func(ctx ssh.Context, password string) error {
			ctx.SetValue(ContextKeyDirectLoginFormat, &DirectLoginAssetReq{
				ConnectToken: token, Protocol: token.Protocol})
			return login(ctx, password, "")
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String()
}

// loginTestKoko logs in like a client that answers the OTP questions in turn.
func loginTestKoko(t *testing.T, addr string, answers ...string) (asked int, err error) {
	t.Helper()
	conf := &gossh.ClientConfig{
		User:            "JMS-test",
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Auth: []gossh.AuthMethod{
			gossh.Password(testTokenSecret),
			gossh.RetryableAuthMethod(gossh.KeyboardInteractive(func(_, _ string, questions []string,
				_ []bool) ([]string, error) {
				res := make([]string, len(questions))
				for i := range questions {
					if asked >= len(answers) {
						return nil, errors.New("asked too often")
					}
					res[i] = answers[asked]
					asked++
				}
				return res, nil
			}), 5),
		},
	}
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A client left waiting for a question must fail the test, not block it.
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	c, _, _, err := gossh.NewClientConn(conn, addr, conf)
	if err == nil {
		_ = c.Close()
	}
	return asked, err
}

func TestDirectSFTPAssetKeyboardInteractive(t *testing.T) {
	cases := []struct {
		name     string
		answers  []string
		ok       bool
		rejected int32
	}{
		{"otp typed by the user", []string{testOTP}, true, 0},
		// WinSCP answers the first hidden question with the stored password.
		{"client fills in its login password first", []string{testTokenSecret, testOTP}, true, 0},
		{"mistyped otp can be entered again", []string{"000000", testOTP}, true, 1},
		{"auto-fill, mistyped, then right", []string{testTokenSecret, "000000", testOTP}, true, 1},
		{"login password is not swallowed twice", []string{testTokenSecret, testTokenSecret, testOTP}, true, 1},
		{"attempts are limited", []string{"1", "2", "3", testOTP}, false, 3},
	}
	for _, c := range cases {
		t.Run(strconv.Quote(c.name), func(t *testing.T) {
			t.Parallel()
			port, rejected := startTestAsset(t)
			begin := time.Now()
			asked, err := loginTestKoko(t, startTestKoko(t, port), c.answers...)
			if (err == nil) != c.ok {
				t.Errorf("login ok = %v after %d questions in %s, want %v: %v",
					err == nil, asked, time.Since(begin).Round(time.Millisecond), c.ok, err)
			}
			if got := rejected.Load(); got != c.rejected {
				t.Errorf("asset rejected %d logins, want %d", got, c.rejected)
			}
			if time.Since(begin) > 4*time.Second {
				t.Error("client was left waiting")
			}
		})
	}
}
