// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package redfish is a small client for the parts of a BMC's Redfish service that describe the BMC
// itself: the manager's IEEE 802.1AR identity certificate, and the TPMGetSignedMeasurements action
// the ComponentIntegrity collection advertises for the BMC's own TPM. Resources decode into gofish
// types where gofish models them; requests go through this package's own client.
//
// The caller supplies the *http.Client, and with it the transport and its TLS policy. Requests
// carry the credentials in a Basic Auth header.
package redfish

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/stmcginnis/gofish/common"
	gofish "github.com/stmcginnis/gofish/redfish"
)

const (
	// Collections, not resources: the member names are vendor-chosen. HPE serves Managers/1, Dell
	// serves Managers/iDRAC.Embedded.1.
	managersPath           = "/redfish/v1/Managers"
	componentIntegrityPath = "/redfish/v1/ComponentIntegrity"

	// hpeIDevIDSuffix is where, under its manager, HPE keeps the IEEE 802.1AR factory identity.
	// Dell publishes its IDevID in the standard per-manager Certificates collection instead, so
	// that is tried first and this is the fallback.
	hpeIDevIDSuffix = "/SecurityService/iLOIDevID/Certificates/1"
)

// Client talks to one BMC. It is not safe for concurrent use: it caches what it has resolved.
type Client struct {
	baseURL  string
	user     string
	password string
	http     *http.Client

	// manager is the BMC's own resource path, resolved once per client.
	manager string
	// integrity is the ComponentIntegrity collection, listed once per client, and how far the
	// search for the quote action has got in it.
	integrity *integritySnapshot
}

// NewClient returns a Client for the Redfish service at endpoint, e.g. "https://bmc.example.com".
// httpClient carries the transport, its TLS policy and its timeout. Every request closes its
// connection, whatever the transport's keep-alive setting: see do.
func NewClient(endpoint, user, password string, httpClient *http.Client) *Client {
	return &Client{
		baseURL:  strings.TrimRight(endpoint, "/"),
		user:     user,
		password: password,
		http:     httpClient,
	}
}

// ErrNotFound marks a 404, so a caller can tell a resource that does not exist from one it could
// not read.
var ErrNotFound = errors.New("not found")

// errUndecodable marks a response that arrived but did not decode, which some BMCs serve with a
// 200 for a resource that does not exist.
var errUndecodable = errors.New("failed to decode response")

// maxResponseSize bounds a response body; Redfish resources are a few kilobytes.
const maxResponseSize = 1 << 20

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("failed to encode request for %s: %w", path, err)
		}
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return fmt.Errorf("failed to build request for %s: %w", path, err)
	}
	req.SetBasicAuth(c.user, c.password)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Some BMCs answer a POST on a reused connection with "EOF", and Go will not retry a POST. A
	// POST can be handed any idle connection an earlier GET left behind, so none is ever reused.
	req.Close = true

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("request to %s failed: %w", path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// A BMC error page can be large and ends up in an attestation error.
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		err = fmt.Errorf("%s %s returned %s: %s", method, path, resp.Status, strings.TrimSpace(string(detail)))
		if resp.StatusCode == http.StatusNotFound {
			err = fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return err
	}
	if out == nil {
		return nil
	}
	// Read first, so a connection that fails mid-body is not mistaken for a body that is not JSON.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return fmt.Errorf("failed to read response from %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%w from %s: %w", errUndecodable, path, err)
	}
	return nil
}

// idevidPath locates the BMC's 802.1AR factory identity, and reports whether it fell back to HPE's
// path. Dell publishes it in the standard per-manager Certificates collection, named for the key
// type (iDEVID_ECC_NIST_P384); HPE keeps it under an OEM SecurityService path outside that
// collection. A collection that is absent or lists no IDevID falls back to the OEM path under the
// same manager, as does one answered with the schema stub iLO serves for a resource it lacks. One
// the BMC failed to list fails instead, rather than surfacing as a miss at a path that BMC may never
// serve.
func (c *Client) idevidPath(ctx context.Context) (string, bool, error) {
	manager, err := c.managerPath(ctx)
	if err != nil {
		return "", false, err
	}
	var certs common.Collection
	err = c.do(ctx, http.MethodGet, manager+"/Certificates", nil, &certs)
	if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, errUndecodable) {
		return "", false, err
	}
	for _, member := range certs.ItemLinks {
		if strings.Contains(strings.ToUpper(member), "IDEVID") {
			return member, false, nil
		}
	}
	return manager + hpeIDevIDSuffix, true, nil
}

// IDevIDChain returns the BMC's factory identity chain in DER form, leaf first, exactly as the BMC
// serves it.
func (c *Client) IDevIDChain(ctx context.Context) ([][]byte, error) {
	path, fallback, err := c.idevidPath(ctx)
	if err != nil {
		return nil, err
	}
	var cert gofish.Certificate
	if err := c.do(ctx, http.MethodGet, path, nil, &cert); err != nil {
		if fallback && errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("BMC lists no IDevID among its manager certificates or at HPE's OEM path: %w", err)
		}
		return nil, err
	}
	var chain [][]byte
	rest := []byte(cert.CertificateString)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			chain = append(chain, block.Bytes)
		}
	}
	if len(chain) == 0 {
		return nil, errors.New("BMC identity certificate is not PEM")
	}
	return chain, nil
}

// managerPath resolves and caches the BMC's own Redfish resource, without a trailing slash: the
// single member of the Managers collection, which holds exactly one entry on a single-node server.
// More than one is an error rather than a guess.
func (c *Client) managerPath(ctx context.Context) (string, error) {
	if c.manager != "" {
		return c.manager, nil
	}
	var managers common.Collection
	if err := c.do(ctx, http.MethodGet, managersPath, nil, &managers); err != nil {
		return "", err
	}
	if n := len(managers.ItemLinks); n != 1 {
		return "", fmt.Errorf("%s has %d members, expected exactly one", managersPath, n)
	}
	c.manager = strings.TrimRight(managers.ItemLinks[0], "/")
	return c.manager, nil
}

// integritySnapshot is how far one client's search of the ComponentIntegrity collection has got.
type integritySnapshot struct {
	// quote is the action the BMC advertises for its own TPM, once a search has found it.
	quote string
	// pending are the members the next search reads: every member at first, then those that
	// failed to read.
	pending []string
}

// tpmFirst orders member URIs with those whose last segment names a TPM, such as HPE's TPM-1,
// ahead of the rest, each group in collection order. The name only orders the reads: it never
// decides what a member is.
func tpmFirst(ids []string) []string {
	var tpms, rest []string
	for _, id := range ids {
		if strings.Contains(strings.ToUpper(path.Base(id)), "TPM") {
			tpms = append(tpms, id)
		} else {
			rest = append(rest, id)
		}
	}
	return append(tpms, rest...)
}

// ErrNoQuoteSupport means the BMC exposes no TPMGetSignedMeasurements action for its own TPM, i.e.
// on no TPM member targeting its manager. Some BMCs list only a host TPM, or a TPM member that
// offers no such action.
var ErrNoQuoteSupport = errors.New("BMC exposes no TPM signed-measurement action for its own TPM")

// quoteTarget finds the ComponentIntegrity member covering the BMC's own TPM, i.e. targeting its
// manager, and returns the action URI it advertises rather than assembling one: the member name
// is vendor-chosen (HPE TPM-1) and so is the action. A TPM member targeting anything else, such as
// the host's TPM, is never quoted. Members named for a TPM are read first, and the search stops at
// the first member that advertises the action for the BMC's own TPM, so the others are read only
// if none of those does. The action is kept, so a later call reads nothing. A member that failed
// to read is read again by the next call, and a collection that failed to list is listed again.
func (c *Client) quoteTarget(ctx context.Context) (string, error) {
	manager, err := c.managerPath(ctx)
	if err != nil {
		return "", err
	}
	if c.integrity == nil {
		var list common.Collection
		if err := c.do(ctx, http.MethodGet, componentIntegrityPath, nil, &list); err != nil {
			return "", err
		}
		c.integrity = &integritySnapshot{pending: list.ItemLinks}
	}
	snapshot := c.integrity
	if snapshot.quote != "" {
		return snapshot.quote, nil
	}
	pending := tpmFirst(snapshot.pending)
	snapshot.pending = nil
	var unreadable error
	for _, id := range pending {
		var ci ComponentIntegrity
		if err := c.do(ctx, http.MethodGet, id, nil, &ci); err != nil {
			snapshot.pending = append(snapshot.pending, id)
			unreadable = errors.Join(unreadable, err)
			continue
		}
		if ci.Type != "TPM" || strings.TrimRight(ci.TargetComponentURI, "/") != manager {
			continue
		}
		if target := ci.Actions.TPMGetSignedMeasurements.Target; target != "" {
			snapshot.quote = target
			return target, nil
		}
	}
	// The member that would have had the action may be the one that could not be read.
	if unreadable != nil {
		return "", fmt.Errorf("no TPM signed-measurement action among the readable ComponentIntegrity members: %w",
			unreadable)
	}
	return "", ErrNoQuoteSupport
}

// TPMSignedMeasurements invokes the TPMGetSignedMeasurements action the BMC advertises for its
// own TPM, with nonce and pcrSelection sent exactly as given, and returns the decoded
// SignedMeasurements blob. The blob's format is the BMC's; this client does not parse it.
func (c *Client) TPMSignedMeasurements(ctx context.Context, nonce, pcrSelection string) ([]byte, error) {
	var out struct {
		SignedMeasurements string `json:"SignedMeasurements"`
	}
	target, err := c.quoteTarget(ctx)
	if err != nil {
		return nil, err
	}
	// PCRSelection is a plain string even where AllowableValues lists several registers; at
	// least one BMC rejects an array with ActionParameterValueTypeError.
	req := map[string]any{"Nonce": nonce, "PCRSelection": pcrSelection}
	if err := c.do(ctx, http.MethodPost, target, req, &out); err != nil {
		return nil, err
	}
	if out.SignedMeasurements == "" {
		return nil, errors.New("BMC returned empty signed measurements")
	}
	blob, err := base64.StdEncoding.DecodeString(out.SignedMeasurements)
	if err != nil {
		return nil, fmt.Errorf("BMC signed measurements are not base64: %w", err)
	}
	return blob, nil
}
