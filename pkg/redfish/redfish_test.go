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

package redfish

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveRoutes answers each path in routes with its body and anything else with a 404, and returns
// how many times a path was read.
func serveRoutes(t *testing.T, routes map[string]string) (*httptest.Server, func(path string) int) {
	t.Helper()
	var mu sync.Mutex
	reads := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reads[r.URL.Path]++
		mu.Unlock()
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return reads[path]
	}
}

// serveTPMDiscovery answers the reads quoteTarget makes, with TPM-1 covering the manager, and
// reports whether the request was one of them.
func serveTPMDiscovery(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/redfish/v1/Managers":
		_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`))
	case "/redfish/v1/ComponentIntegrity":
		_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/ComponentIntegrity/TPM-1"}]}`))
	case "/redfish/v1/ComponentIntegrity/TPM-1":
		_, _ = w.Write([]byte(`{"ComponentIntegrityType":"TPM","TargetComponentURI":"/redfish/v1/Managers/1",
			"Actions":{"#ComponentIntegrity.TPMGetSignedMeasurements":{"target":"/quote"}}}`))
	default:
		return false
	}
	return true
}

func clientFor(server *httptest.Server) *Client {
	return NewClient(server.URL, "user", "secret", server.Client())
}

// A BMC can serve the leaf, intermediates and the root in one CertificateString. Returning the
// whole chain lets a verifier anchor on the root alone.
func TestIDevIDChainKeepsEveryCertificate(t *testing.T) {
	const chain = `-----BEGIN CERTIFICATE-----
MIIBAQ==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBAg==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBAw==
-----END CERTIFICATE-----
`
	body, err := json.Marshal(map[string]string{"CertificateString": chain})
	require.NoError(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redfish/v1/Managers":
			_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`))
		case "/redfish/v1/Managers/1/Certificates":
			_, _ = w.Write([]byte(`{"Members":[]}`))
		default:
			_, _ = w.Write(body)
		}
	}))
	defer server.Close()

	got, err := clientFor(server).IDevIDChain(t.Context())

	require.NoError(t, err)
	require.Len(t, got, 3, "leaf plus intermediates plus root")
	assert.Equal(t, []byte{0x30, 0x82, 0x01, 0x01}, got[0], "the leaf comes first")
}

// A Dell iDRAC: the manager member is named differently, the IDevID lives in the standard
// per-manager Certificates collection, and the ComponentIntegrity TPM member exposes no
// signed-measurement action. Nothing may be assembled from an HPE-shaped constant.
func TestClientWorksAgainstADellShapedBMC(t *testing.T) {
	routes := map[string]string{
		"/redfish/v1/Managers": `{"Members":[{"@odata.id":"/redfish/v1/Managers/iDRAC.Embedded.1"}]}`,
		"/redfish/v1/Managers/iDRAC.Embedded.1/Certificates": `{"Members":[
			{"@odata.id":"/redfish/v1/Managers/iDRAC.Embedded.1/Certificates/iDEVID_ECC_NIST_P384"}]}`,
		"/redfish/v1/Managers/iDRAC.Embedded.1/Certificates/iDEVID_ECC_NIST_P384": `{
			"CertificateString":"-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----\n"}`,
		// HostTPM is the host's TPM, not the iDRAC's, and there is no TPM member for the iDRAC.
		"/redfish/v1/ComponentIntegrity": `{"Members":[
			{"@odata.id":"/redfish/v1/ComponentIntegrity/HostTPM"}]}`,
		"/redfish/v1/ComponentIntegrity/HostTPM": `{
			"Id":"HostTPM","ComponentIntegrityType":"TPM",
			"TargetComponentURI":"/redfish/v1/Systems/System.Embedded.1/","Actions":{"Oem":{}}}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	client := clientFor(server)

	chain, err := client.IDevIDChain(t.Context())
	require.NoError(t, err, "the IDevID is in the standard collection, not HPE's OEM path")
	require.Len(t, chain, 1)

	_, err = client.TPMSignedMeasurements(t.Context(), "00112233445566778899aabbccddeeff", "PCR0")
	assert.ErrorIs(t, err, ErrNoQuoteSupport, "no TPM of its own to quote, so the identity is all there is")
}

// A TPM member that covers the manager but advertises no action is a BMC that cannot quote.
func TestQuoteTargetReportsAManagerTPMWithoutAnAction(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redfish/v1/ComponentIntegrity/TPM-1":
			_, _ = w.Write([]byte(`{"ComponentIntegrityType":"TPM","TargetComponentURI":"/redfish/v1/Managers/1"}`))
		default:
			if !serveTPMDiscovery(w, r) {
				http.NotFound(w, r)
			}
		}
	}))
	defer server.Close()

	_, err := clientFor(server).quoteTarget(t.Context())

	assert.ErrorIs(t, err, ErrNoQuoteSupport)
}

// A Certificates collection that is absent or lists no IDevID sends the client to HPE's OEM path.
// One the BMC failed to list must surface as that failure, not as a miss at a path an iDRAC never
// served.
func TestIDevIDChainFallsBackUnlessTheCollectionFailedToList(t *testing.T) {
	cert, err := json.Marshal(map[string]string{
		"CertificateString": "-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----\n",
	})
	require.NoError(t, err)

	t.Run("an iLO with no collection uses the OEM path", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/redfish/v1/Managers":
				_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`))
			case "/redfish/v1/Managers/1" + hpeIDevIDSuffix:
				_, _ = w.Write(cert)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		chain, err := clientFor(server).IDevIDChain(t.Context())

		require.NoError(t, err)
		assert.Len(t, chain, 1)
	})

	t.Run("an iLO that answers the collection with its schema stub uses the OEM path", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/redfish/v1/Managers":
				_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`))
			case "/redfish/v1/Managers/1/Certificates":
				_, _ = w.Write([]byte("{\n  error:\n  {\n    code: string,\n    message: string\n  }\n}"))
			case "/redfish/v1/Managers/1" + hpeIDevIDSuffix:
				_, _ = w.Write(cert)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		chain, err := clientFor(server).IDevIDChain(t.Context())

		require.NoError(t, err)
		assert.Len(t, chain, 1)
	})

	t.Run("an iDRAC that cannot list its collection says so", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/redfish/v1/Managers":
				_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Managers/iDRAC.Embedded.1"}]}`))
			case "/redfish/v1/Managers/iDRAC.Embedded.1/Certificates":
				http.Error(w, "internal error", http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		_, err := clientFor(server).IDevIDChain(t.Context())

		require.ErrorContains(t, err, "/redfish/v1/Managers/iDRAC.Embedded.1/Certificates returned 500")
		assert.NotContains(t, err.Error(), hpeIDevIDSuffix)
	})

	t.Run("a BMC with neither says so", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/redfish/v1/Managers":
				_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Managers/iDRAC.Embedded.1"}]}`))
			case "/redfish/v1/Managers/iDRAC.Embedded.1/Certificates":
				_, _ = w.Write([]byte(`{"Members":[]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		_, err := clientFor(server).IDevIDChain(t.Context())

		require.ErrorIs(t, err, ErrNotFound)
		assert.ErrorContains(t, err, "lists no IDevID")
	})
}

// The client sends the nonce and PCR selection exactly as given. How long a nonce a BMC will sign
// intact is the caller's decision, not something the client fixes up.
func TestTPMSignedMeasurementsSendsTheRequestUnmodified(t *testing.T) {
	var got map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveTPMDiscovery(w, r) {
			return
		}
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		_, _ = w.Write([]byte(`{"SignedMeasurements":"AAECAw=="}`))
	}))
	defer server.Close()

	nonce := strings.Repeat("ab", 32)
	blob, err := clientFor(server).TPMSignedMeasurements(t.Context(), nonce, "PCR0")

	require.NoError(t, err)
	assert.Equal(t, []byte{0x00, 0x01, 0x02, 0x03}, blob, "the blob is returned raw for the caller to parse")
	assert.Equal(t, nonce, got["Nonce"], "the nonce must not be truncated or re-encoded")
	assert.Equal(t, "PCR0", got["PCRSelection"], "a plain string, not an array")
}

func TestTPMSignedMeasurementsRejectsAnEmptyOrUndecodableBlob(t *testing.T) {
	// The discovery paths have to be served, or the call returns ErrNoQuoteSupport before it
	// ever looks at the blob and the test passes for the wrong reason.
	for _, tt := range []struct{ name, body, wantErr string }{
		{"empty", `{"SignedMeasurements":""}`, "empty"},
		{"not base64", `{"SignedMeasurements":"not base64!"}`, "base64"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !serveTPMDiscovery(w, r) {
					_, _ = w.Write([]byte(tt.body))
				}
			}))
			defer server.Close()

			_, err := clientFor(server).TPMSignedMeasurements(t.Context(), "abcdef", "PCR0")

			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// Only the TPM covering the BMC's own manager is quoted. A host TPM listed first, with the same
// action, would put the host's PCR where the BMC's belongs.
func TestQuoteTargetIgnoresAHostTPM(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redfish/v1/ComponentIntegrity":
			_, _ = w.Write([]byte(`{"Members":[
				{"@odata.id":"/redfish/v1/ComponentIntegrity/TPM-0"},
				{"@odata.id":"/redfish/v1/ComponentIntegrity/TPM-1"}]}`))
		case "/redfish/v1/ComponentIntegrity/TPM-0":
			_, _ = w.Write([]byte(`{"ComponentIntegrityType":"TPM","TargetComponentURI":"/redfish/v1/Systems/1",
				"Actions":{"#ComponentIntegrity.TPMGetSignedMeasurements":{"target":"/host-quote"}}}`))
		default:
			if !serveTPMDiscovery(w, r) {
				http.NotFound(w, r)
			}
		}
	}))
	defer server.Close()

	target, err := clientFor(server).quoteTarget(t.Context())

	require.NoError(t, err)
	assert.Equal(t, "/quote", target)
}

// A TPM member the BMC failed to serve may be the one with the action, so it must not read as a BMC
// that cannot quote, and must be read again on the next attempt.
func TestQuoteTargetDoesNotMistakeAnUnreadableMemberForNoSupport(t *testing.T) {
	var mu sync.Mutex
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redfish/v1/ComponentIntegrity/TPM-1" {
			mu.Lock()
			reads++
			mu.Unlock()
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if !serveTPMDiscovery(w, r) {
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := clientFor(server)

	for range 2 {
		_, err := client.TPMSignedMeasurements(t.Context(), "abcdef", "PCR0")
		require.ErrorContains(t, err, "returned 503")
		assert.NotErrorIs(t, err, ErrNoQuoteSupport)
	}
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 2, reads, "a snapshot with an unreadable member must not be cached")
}

// The BMC's own TPM is found without reading the member listed ahead of it, and a second search on
// the same client reads nothing.
func TestQuoteTargetReadsTheTPMMembersFirst(t *testing.T) {
	const (
		slot = "/redfish/v1/ComponentIntegrity/Slot-1"
		tpm  = "/redfish/v1/ComponentIntegrity/TPM-1"
	)
	server, reads := serveRoutes(t, map[string]string{
		"/redfish/v1/Managers":           `{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`,
		"/redfish/v1/ComponentIntegrity": `{"Members":[{"@odata.id":"` + slot + `"},{"@odata.id":"` + tpm + `"}]}`,
		slot:                             `{"ComponentIntegrityType":"SPDM","TargetComponentURI":"/redfish/v1/Chassis/1"}`,
		tpm: `{"ComponentIntegrityType":"TPM","TargetComponentURI":"/redfish/v1/Managers/1",
			"Actions":{"#ComponentIntegrity.TPMGetSignedMeasurements":{"target":"/quote"}}}`,
	})
	client := clientFor(server)

	for range 2 {
		target, err := client.quoteTarget(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "/quote", target)
	}
	assert.Equal(t, 0, reads(slot), "listed first, but the TPM is found without it")
	assert.Equal(t, 1, reads(tpm))
	assert.Equal(t, 1, reads("/redfish/v1/ComponentIntegrity"))
}

// A member that fails to read does not stop the search, and once the BMC's own TPM is found the
// next search reads nothing, that member included.
func TestQuoteTargetLooksPastAMemberThatFailedToRead(t *testing.T) {
	var mu sync.Mutex
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redfish/v1/ComponentIntegrity":
			_, _ = w.Write([]byte(`{"Members":[
				{"@odata.id":"/redfish/v1/ComponentIntegrity/TPM-0"},
				{"@odata.id":"/redfish/v1/ComponentIntegrity/TPM-1"}]}`))
		case "/redfish/v1/ComponentIntegrity/TPM-0":
			mu.Lock()
			reads++
			mu.Unlock()
			http.Error(w, "busy", http.StatusServiceUnavailable)
		default:
			if !serveTPMDiscovery(w, r) {
				http.NotFound(w, r)
			}
		}
	}))
	defer server.Close()
	client := clientFor(server)

	for range 2 {
		target, err := client.quoteTarget(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "/quote", target)
	}
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 1, reads, "the second search already has its answer")
}

// The name only orders the reads: a member not named for a TPM can still be the BMC's own.
func TestQuoteTargetDoesNotDependOnTheMemberName(t *testing.T) {
	server, _ := serveRoutes(t, map[string]string{
		"/redfish/v1/Managers": `{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`,
		"/redfish/v1/ComponentIntegrity": `{"Members":[
			{"@odata.id":"/redfish/v1/ComponentIntegrity/Slot-1"},
			{"@odata.id":"/redfish/v1/ComponentIntegrity/RoT"}]}`,
		"/redfish/v1/ComponentIntegrity/Slot-1": `{"ComponentIntegrityType":"SPDM","TargetComponentURI":"/redfish/v1/Chassis/1"}`,
		"/redfish/v1/ComponentIntegrity/RoT": `{"ComponentIntegrityType":"TPM","TargetComponentURI":"/redfish/v1/Managers/1",
			"Actions":{"#ComponentIntegrity.TPMGetSignedMeasurements":{"target":"/quote"}}}`,
	})

	target, err := clientFor(server).quoteTarget(t.Context())

	require.NoError(t, err)
	assert.Equal(t, "/quote", target)
}

// More than one manager is not a single-node BMC, and guessing which is its own could read another
// node's identity.
func TestIDevIDChainRejectsMoreThanOneManager(t *testing.T) {
	server, _ := serveRoutes(t, map[string]string{
		"/redfish/v1/Managers": `{"Members":[
			{"@odata.id":"/redfish/v1/Managers/1"},
			{"@odata.id":"/redfish/v1/Managers/2"}]}`,
	})

	_, err := clientFor(server).IDevIDChain(t.Context())

	require.ErrorContains(t, err, "/redfish/v1/Managers has 2 members, expected exactly one")
}

// A 200 with a JSON null body decodes as an empty resource rather than panicking: a null
// Certificates collection lists no IDevID, so the OEM path is read, and a null certificate is not PEM.
func TestIDevIDChainTreatsANullBodyAsEmpty(t *testing.T) {
	oem := "/redfish/v1/Managers/1" + hpeIDevIDSuffix
	server, reads := serveRoutes(t, map[string]string{
		"/redfish/v1/Managers":                `{"Members":[{"@odata.id":"/redfish/v1/Managers/1"}]}`,
		"/redfish/v1/Managers/1/Certificates": "null",
		oem:                                   "null",
	})

	_, err := clientFor(server).IDevIDChain(t.Context())

	require.ErrorContains(t, err, "BMC identity certificate is not PEM")
	assert.Equal(t, 1, reads(oem))
}

// A collection the BMC failed to list is not kept, so the next search lists it again.
func TestQuoteTargetListsTheCollectionAgainAfterAFailure(t *testing.T) {
	var mu sync.Mutex
	lists := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redfish/v1/ComponentIntegrity" {
			mu.Lock()
			lists++
			first := lists == 1
			mu.Unlock()
			if first {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
		}
		if !serveTPMDiscovery(w, r) {
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := clientFor(server)

	_, err := client.quoteTarget(t.Context())
	require.ErrorContains(t, err, "returned 503")
	target, err := client.quoteTarget(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "/quote", target)
}

// A BMC that does not answer fails the request rather than reading as a resource that is absent.
func TestIDevIDChainReportsABMCThatDoesNotAnswer(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close() // nothing will answer

	_, err := clientFor(server).IDevIDChain(t.Context())

	require.ErrorContains(t, err, "request to /redfish/v1/Managers failed")
	assert.NotErrorIs(t, err, ErrNotFound)
}
