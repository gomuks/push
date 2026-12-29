// gomuks/push - A push gateway for gomuks android and iOS.
// Copyright (C) 2024-2026 Tulir Asokan
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package main

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	firebase "firebase.google.com/go/v4"
	"firebase.google.com/go/v4/messaging"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/hlog"
	"go.mau.fi/util/exerrors"
	"go.mau.fi/util/exhttp"
	"go.mau.fi/util/exzerolog"
	"go.mau.fi/util/requestlog"
	"go.mau.fi/zeroconfig"
	"google.golang.org/api/option"
)

var defaultFCMPackageName = os.Getenv("FCM_PACKAGE_NAME")
var fcmClients = make(map[string]*messaging.Client)

type CredentialType string

const (
	CredentialTypeFCM  CredentialType = "fcm"
	CredentialTypeAPNs CredentialType = "apns"
)

type CredentialItem struct {
	Type        CredentialType `json:"type"`
	AppIDs      []string       `json:"app_ids"`
	Credentials jsontext.Value `json:"credentials"`
}

func readConfig(ctx context.Context) error {
	f, err := os.Open(os.Getenv("PUSH_CREDENTIALS_FILE"))
	if err != nil {
		return fmt.Errorf("failed to open credentials file: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()
	var creds []CredentialItem
	if err = json.UnmarshalRead(f, &creds); err != nil {
		return fmt.Errorf("failed to decode credentials: %w", err)
	}
	for _, cred := range creds {
		switch cred.Type {
		case CredentialTypeFCM, "":
			err = addFCMClient(ctx, &cred)
		case CredentialTypeAPNs:
			err = addAPNsClient(&cred)
		default:
			err = fmt.Errorf("unknown credential type %q", cred.Type)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func addFCMClient(ctx context.Context, cred *CredentialItem) error {
	app, err := firebase.NewApp(ctx, nil, option.WithAuthCredentialsJSON(option.ServiceAccount, cred.Credentials))
	if err != nil {
		return fmt.Errorf("failed to create firebase app for credentials: %w", err)
	}
	fcmClient, err := app.Messaging(ctx)
	if err != nil {
		return fmt.Errorf("failed to create FCM client for credentials: %w", err)
	}
	for _, appID := range cred.AppIDs {
		fcmClients[appID] = fcmClient
	}
	return nil
}

func addAPNsClient(cred *CredentialItem) error {
	var apnsCreds APNsCredentials
	if err := json.Unmarshal(cred.Credentials, &apnsCreds); err != nil {
		return fmt.Errorf("failed to decode APNs credentials: %w", err)
	}
	apnsClient, err := NewAPNsClient(&apnsCreds)
	if err != nil {
		return fmt.Errorf("failed to create APNs client for credentials: %w", err)
	}
	for _, appID := range cred.AppIDs {
		apnsClients[appID] = apnsClient
	}
	return nil
}

func main() {
	log := exerrors.Must((&zeroconfig.Config{
		Writers: []zeroconfig.WriterConfig{{
			Type:     zeroconfig.WriterTypeStdout,
			Format:   zeroconfig.LogFormatPrettyColored,
			MinLevel: new(zerolog.InfoLevel),
		}, {
			Type:       zeroconfig.WriterTypeFile,
			Format:     zeroconfig.LogFormatJSON,
			Filename:   "/var/log/gomuks-push.log",
			MaxSize:    100,
			MaxAge:     7,
			MaxBackups: 10,
		}},
		MinLevel: new(zerolog.TraceLevel),
	}).Compile())
	exzerolog.SetupDefaults(log)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /_gomuks/push/fcm", handleFCMPush)
	mux.HandleFunc("POST /_gomuks/push/apns", handleAPNsPush)
	mux.HandleFunc("GET /{$}", handleIndex)
	server := http.Server{
		Addr: fmt.Sprintf("%s:%s", os.Getenv("HOST"), cmp.Or(os.Getenv("PORT"), "8080")),
		Handler: exhttp.ApplyMiddleware(
			mux,
			hlog.NewHandler(*log),
			requestlog.AccessLogger(requestlog.Options{TrustXForwardedFor: true}),
		),
		Protocols: &http.Protocols{},
	}
	server.Protocols.SetHTTP1(true)
	server.Protocols.SetUnencryptedHTTP2(true)
	ctx := log.WithContext(context.Background())
	exerrors.PanicIfNotNil(readConfig(ctx))
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		<-c
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		exerrors.PanicIfNotNil(server.Shutdown(ctx))
		cancel()
	}()
	log.Info().Str("listen_address", server.Addr).Msg("Starting server")
	err := server.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		panic(err)
	}
}

//go:embed index.html
var indexPage []byte

func handleIndex(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(indexPage)
}

type PushRequest struct {
	Token        string `json:"token"`
	Fid          string `json:"fid"`
	Owner        string `json:"owner"`
	Payload      []byte `json:"payload"`
	HighPriority bool   `json:"high_priority"`
	AppID        string `json:"app_id,omitempty"`
	Expiration   int64  `json:"expiration,omitzero"`

	// Only for APNs
	Background bool `json:"background,omitzero"`
	Sandbox    bool `json:"sandbox,omitzero"`
	VoIP       bool `json:"voip,omitzero"`
}

func (pr *PushRequest) ToFCM() (*messaging.Client, *messaging.Message, int) {
	appID := cmp.Or(pr.AppID, defaultFCMPackageName)
	client, hasClient := fcmClients[appID]
	if !hasClient {
		return nil, nil, http.StatusForbidden
	}
	return client, &messaging.Message{
		Data: map[string]string{
			"payload": base64.StdEncoding.EncodeToString(pr.Payload),
		},
		Android: &messaging.AndroidConfig{
			RestrictedPackageName: appID,
			Priority:              pr.GetPriority(),
			TTL:                   pr.GetTTL(),
		},
		//lint:ignore SA1019 push tokens are still in use
		Token: pr.Token,
		Fid:   pr.Fid,
	}, 0
}

func (pr *PushRequest) GetPriority() string {
	if pr.HighPriority {
		return "high"
	}
	return "normal"
}

func (pr *PushRequest) GetTTL() *time.Duration {
	if pr.Expiration == 0 {
		if pr.VoIP {
			return new(time.Duration(0))
		}
		return nil
	}
	ttl := max(time.Until(time.Unix(pr.Expiration, 0)), 0)
	return &ttl
}

const maxPayloadLength = 4000
const maxRequestLength = 5 * 1024

func readPushRequest(r *http.Request) (*PushRequest, int) {
	var req PushRequest
	if r.ContentLength > maxRequestLength {
		return nil, http.StatusRequestEntityTooLarge
	} else if err := json.UnmarshalRead(io.LimitReader(r.Body, maxRequestLength), &req); err != nil {
		return nil, http.StatusBadRequest
	} else if base64.StdEncoding.EncodedLen(len(req.Payload)) > maxPayloadLength {
		return nil, http.StatusRequestEntityTooLarge
	}
	return &req, 0
}

func (pr *PushRequest) isValid() bool {
	return len(pr.Owner) > 0 && len(pr.Owner) <= 255 && len(pr.Token) <= 200 && len(pr.Fid) <= 200 &&
		(pr.Fid == "") != (pr.Token == "") &&
		(pr.Expiration == 0 || (pr.Expiration >= time.Now().Unix() && pr.Expiration < time.Now().Add(1*time.Hour).Unix()))
}

func handleFCMPush(w http.ResponseWriter, r *http.Request) {
	req, status := readPushRequest(r)
	if status != 0 {
		w.WriteHeader(status)
	} else if !req.isValid() {
		w.WriteHeader(http.StatusBadRequest)
	} else if client, payload, stat := req.ToFCM(); stat != 0 {
		w.WriteHeader(stat)
	} else if resp, err := client.Send(r.Context(), payload); err != nil {
		hlog.FromRequest(r).
			Err(err).
			Str("push_token", req.Token).
			Str("installation_id", req.Fid).
			Str("app_id", payload.Android.RestrictedPackageName).
			Str("owner", req.Owner).
			Int64("expiration", req.Expiration).
			Msg("Failed to send FCM request")
		if messaging.IsSenderIDMismatch(err) || messaging.IsUnregistered(err) {
			w.WriteHeader(http.StatusNotFound)
		} else if messaging.IsQuotaExceeded(err) {
			w.WriteHeader(http.StatusTooManyRequests)
		} else if messaging.IsInvalidArgument(err) {
			w.WriteHeader(http.StatusBadRequest)
		} else {
			w.WriteHeader(http.StatusInternalServerError)
		}
	} else {
		hlog.FromRequest(r).
			Err(err).
			Str("push_token", req.Token).
			Str("installation_id", req.Fid).
			Str("message_id", resp).
			Str("app_id", payload.Android.RestrictedPackageName).
			Str("owner", req.Owner).
			Int64("expiration", req.Expiration).
			Msg("Sent FCM request")
		w.Header().Set("Content-Length", strconv.Itoa(len(resp)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resp))
	}
}
