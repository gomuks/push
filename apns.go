// gomuks/push - A push gateway for gomuks android and iOS.
// Copyright (C) 2026 Tulir Asokan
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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/rs/zerolog/hlog"
)

const (
	apnsProductionURL = "https://api.push.apple.com"
	apnsSandboxURL    = "https://api.sandbox.push.apple.com"

	maxAPNsPayloadLength = 4096
	apnsTokenLifetime    = 40 * time.Minute
)

type APNsCredentials struct {
	TeamID     string `json:"team_id"`
	KeyID      string `json:"key_id"`
	PrivateKey string `json:"private_key"`
}

type APNsClient struct {
	teamID string
	keyID  string
	key    *ecdsa.PrivateKey

	http          *http.Client
	productionURL string
	sandboxURL    string

	tokenLock    sync.Mutex
	token        string
	tokenCreated time.Time
}

var apnsClients = make(map[string]*APNsClient)

func NewAPNsClient(creds *APNsCredentials) (*APNsClient, error) {
	if creds.TeamID == "" || creds.KeyID == "" {
		return nil, errors.New("team_id and key_id are required")
	}
	block, _ := pem.Decode([]byte(creds.PrivateKey))
	if block == nil {
		return nil, errors.New("private_key is not valid PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private_key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("private_key is not a P-256 key")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: 30 * time.Second,
		PingTimeout:     5 * time.Second,
	}
	return &APNsClient{
		teamID:        creds.TeamID,
		keyID:         creds.KeyID,
		key:           key,
		http:          &http.Client{Transport: transport, Timeout: 9 * time.Second},
		productionURL: apnsProductionURL,
		sandboxURL:    apnsSandboxURL,
	}, nil
}

func (ac *APNsClient) getToken() (string, error) {
	ac.tokenLock.Lock()
	defer ac.tokenLock.Unlock()
	now := time.Now()
	if ac.token != "" && now.Sub(ac.tokenCreated) < apnsTokenLifetime {
		return ac.token, nil
	}
	header, err := json.Marshal(map[string]any{"alg": "ES256", "kid": ac.keyID})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{"iss": ac.teamID, "iat": now.Unix()})
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	hash := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, ac.key, hash[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	ac.token = unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
	ac.tokenCreated = now
	return ac.token, nil
}

type APNsAlert struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type APNsAPS struct {
	Alert            *APNsAlert `json:"alert,omitempty"`
	Sound            string     `json:"sound,omitempty"`
	MutableContent   int        `json:"mutable-content,omitzero"`
	ContentAvailable int        `json:"content-available,omitzero"`
}

type APNsPayload struct {
	APS     APNsAPS `json:"aps"`
	Payload []byte  `json:"payload"`
}

type APNsError struct {
	StatusCode int    `json:"-"`
	Reason     string `json:"reason"`
}

func (ae *APNsError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", ae.StatusCode, ae.Reason)
}

func (ae *APNsError) IsTokenInvalid() bool {
	return ae.StatusCode == http.StatusGone || ae.Reason == "BadDeviceToken" || ae.Reason == "DeviceTokenNotForTopic"
}

func (pr *PushRequest) ToAPNs() *APNsPayload {
	payload := &APNsPayload{Payload: pr.Payload}
	if pr.VoIP {
		return payload
	} else if pr.Background {
		payload.APS.ContentAvailable = 1
		return payload
	}
	payload.APS.Alert = &APNsAlert{Title: "gomuks", Body: "New message"}
	payload.APS.MutableContent = 1
	if pr.HighPriority {
		payload.APS.Sound = "default"
	}
	return payload
}

func (ac *APNsClient) Send(ctx context.Context, pr *PushRequest) (string, error) {
	payload, err := json.Marshal(pr.ToAPNs())
	if err != nil {
		return "", fmt.Errorf("failed to marshal payload: %w", err)
	} else if len(payload) > maxAPNsPayloadLength {
		return "", &APNsError{StatusCode: http.StatusRequestEntityTooLarge, Reason: "PayloadTooLarge"}
	}
	token, err := ac.getToken()
	if err != nil {
		return "", fmt.Errorf("failed to create provider token: %w", err)
	}
	baseURL := ac.productionURL
	if pr.Sandbox {
		baseURL = ac.sandboxURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/3/device/"+pr.Token, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("failed to prepare request: %w", err)
	}
	req.Header.Set("Authorization", "bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	switch {
	case pr.VoIP:
		req.Header.Set("Apns-Topic", pr.AppID+".voip")
		req.Header.Set("Apns-Push-Type", "voip")
	case pr.Background:
		req.Header.Set("Apns-Topic", pr.AppID)
		req.Header.Set("Apns-Push-Type", "background")
	default:
		req.Header.Set("Apns-Topic", pr.AppID)
		req.Header.Set("Apns-Push-Type", "alert")
	}
	if pr.VoIP || pr.Expiration != 0 {
		req.Header.Set("Apns-Expiration", strconv.FormatInt(pr.Expiration, 10))
	}
	if pr.HighPriority && !pr.Background {
		req.Header.Set("Apns-Priority", "10")
	} else {
		req.Header.Set("Apns-Priority", "5")
	}
	resp, err := ac.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to send request: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		apnsErr := &APNsError{StatusCode: resp.StatusCode}
		_ = json.UnmarshalRead(io.LimitReader(resp.Body, 4096), apnsErr)
		return "", apnsErr
	}
	return resp.Header.Get("Apns-Id"), nil
}

func (pr *PushRequest) isValidForAPNs() bool {
	_, err := hex.DecodeString(pr.Token)
	return pr.isValid() && pr.Token != "" && err == nil
}

func handleAPNsPush(w http.ResponseWriter, r *http.Request) {
	req, status := readPushRequest(r)
	if status != 0 {
		w.WriteHeader(status)
		return
	} else if !req.isValidForAPNs() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	client, ok := apnsClients[req.AppID]
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	messageID, err := client.Send(r.Context(), req)
	log := hlog.FromRequest(r).With().
		Str("push_token", req.Token).
		Str("app_id", req.AppID).
		Str("owner", req.Owner).
		Bool("sandbox", req.Sandbox).
		Bool("background", req.Background).
		Bool("voip", req.VoIP).
		Int64("expiration", req.Expiration).
		Logger()
	if err != nil {
		log.Err(err).Msg("Failed to send APNs request")
		apnsErr, ok := errors.AsType[*APNsError](err)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
		} else if apnsErr.IsTokenInvalid() {
			w.WriteHeader(http.StatusNotFound)
		} else if apnsErr.StatusCode == http.StatusTooManyRequests || apnsErr.StatusCode == http.StatusRequestEntityTooLarge {
			w.WriteHeader(apnsErr.StatusCode)
		} else {
			w.WriteHeader(http.StatusInternalServerError)
		}
		return
	}
	log.Info().Str("message_id", messageID).Msg("Sent APNs request")
	w.Header().Set("Content-Length", strconv.Itoa(len(messageID)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(messageID))
}
