package turnstile_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

func TestParseResponseSuccessAndMetadata(t *testing.T) {
	t.Parallel()

	body := []byte(`{
		"success": true,
		"challenge_ts": "2022-02-28T15:14:30.096Z",
		"hostname": "example.com",
		"error-codes": [],
		"action": "login",
		"cdata": "sessionid-123456789",
		"metadata": {"ephemeral_id": "x:9f78e0ed210960d7693b167e"},
		"future_field": {"nested": [1, true, null]}
	}`)

	resp, err := turnstile.ParseResponse(http.StatusOK, body)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.Success() {
		t.Fatal("expected Success() == true")
	}
	if len(resp.ErrorCodes()) != 0 {
		t.Fatalf("expected empty error codes, got %v", resp.ErrorCodes())
	}
	wantTS := time.Date(2022, 2, 28, 15, 14, 30, 96_000_000, time.UTC)
	if !resp.ChallengeTS().Equal(wantTS) {
		t.Errorf("ChallengeTS = %v, want %v", resp.ChallengeTS(), wantTS)
	}
	if resp.Hostname() != "example.com" {
		t.Errorf("Hostname = %q, want example.com", resp.Hostname())
	}
	if resp.Action() != "login" {
		t.Errorf("Action = %q, want login", resp.Action())
	}
	if resp.CData() != "sessionid-123456789" {
		t.Errorf("CData = %q", resp.CData())
	}
	meta1 := resp.Metadata()
	if !bytes.Contains(meta1, []byte(`"ephemeral_id"`)) {
		t.Errorf("Metadata = %s", string(meta1))
	}
	// Mutating returned metadata copy must not affect Response.
	meta1[0] = 'X'
	if resp.Metadata()[0] != '{' {
		t.Error("Metadata() returned an aliased slice instead of a defensive copy")
	}
}

func TestParseResponseFailuresAndEmptyCodes(t *testing.T) {
	t.Parallel()

	t.Run("known codes", func(t *testing.T) {
		t.Parallel()
		resp, err := turnstile.ParseResponse(http.StatusOK, []byte(`{"success":false,"error-codes":["invalid-input-response","timeout-or-duplicate"]}`))
		if !errors.Is(err, turnstile.ErrRejected) {
			t.Fatalf("expected ErrRejected, got %v", err)
		}
		if resp.Success() {
			t.Fatal("expected Success() == false")
		}
		want := []turnstile.ErrorCode{turnstile.InvalidInputResponse, turnstile.TimeoutOrDuplicate}
		if !slices.Equal(turnstile.Codes(err), want) {
			t.Errorf("Codes(err) = %v, want %v", turnstile.Codes(err), want)
		}
		if !slices.Equal(resp.ErrorCodes(), want) {
			t.Errorf("resp.ErrorCodes() = %v, want %v", resp.ErrorCodes(), want)
		}
	})

	t.Run("empty error-codes fails closed with unexpected", func(t *testing.T) {
		t.Parallel()
		for _, body := range []string{
			`{"success":false,"error-codes":[]}`,
			`{"success":false}`,
		} {
			resp, err := turnstile.ParseResponse(http.StatusOK, []byte(body))
			if !errors.Is(err, turnstile.ErrRejected) {
				t.Fatalf("body %s: expected ErrRejected, got %v", body, err)
			}
			if resp.Success() {
				t.Fatalf("body %s: expected Success() == false", body)
			}
			if !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.Unexpected}) {
				t.Errorf("body %s: Codes = %v, want [unexpected]", body, turnstile.Codes(err))
			}
		}
	})
}

func TestParseResponseStrictRejections(t *testing.T) {
	t.Parallel()

	oversized := `{"success":true,"error-codes":[],"cdata":"` + strings.Repeat("a", turnstile.MaxResponseBytes) + `"}`

	cases := []struct {
		name   string
		status int
		body   []byte
	}{
		{"non-200 status 201", http.StatusCreated, []byte(`{"success":true,"error-codes":[]}`)},
		{"non-200 status 500", http.StatusInternalServerError, []byte(`{"success":true,"error-codes":[]}`)},
		{"empty body", http.StatusOK, nil},
		{"oversized body", http.StatusOK, []byte(oversized)},
		{"invalid utf8", http.StatusOK, []byte("{\"success\":true,\"action\":\"\xff\"}")},
		{"unpaired utf16 surrogate", http.StatusOK, []byte(`{"success":true,"action":"\ud800"}`)},
		{"not json", http.StatusOK, []byte(`<html>maintenance</html>`)},
		{"json array", http.StatusOK, []byte(`[true]`)},
		{"json null", http.StatusOK, []byte(`null`)},
		{"missing success", http.StatusOK, []byte(`{"error-codes":[]}`)},
		{"uppercase Success", http.StatusOK, []byte(`{"Success":true,"error-codes":[]}`)},
		{"mixed case SUCCESS", http.StatusOK, []byte(`{"SUCCESS":true}`)},
		{"string success true", http.StatusOK, []byte(`{"success":"true","error-codes":[]}`)},
		{"int success 1", http.StatusOK, []byte(`{"success":1,"error-codes":[]}`)},
		{"null success", http.StatusOK, []byte(`{"success":null,"error-codes":[]}`)},
		{"duplicate success keys", http.StatusOK, []byte(`{"success":false,"success":true}`)},
		{"escaped duplicate success key", http.StatusOK, []byte(`{"\u0073uccess":false,"success":true}`)},
		{"duplicate error-codes", http.StatusOK, []byte(`{"success":true,"error-codes":[],"error-codes":[]}`)},
		{"nested duplicate in metadata", http.StatusOK, []byte(`{"success":true,"metadata":{"a":1,"a":2}}`)},
		{"nested duplicate in unknown field", http.StatusOK, []byte(`{"success":true,"extra":{"k":1,"k":2}}`)},
		{"contradictory success true with error-codes", http.StatusOK, []byte(`{"success":true,"error-codes":["bad-request"]}`)},
		{"scalar error-codes", http.StatusOK, []byte(`{"success":false,"error-codes":"bad-request"}`)},
		{"object error-codes", http.StatusOK, []byte(`{"success":false,"error-codes":{"a":"b"}}`)},
		{"null error-codes", http.StatusOK, []byte(`{"success":false,"error-codes":null}`)},
		{"non-string item in error-codes", http.StatusOK, []byte(`{"success":false,"error-codes":[123]}`)},
		{"empty string item in error-codes", http.StatusOK, []byte(`{"success":false,"error-codes":[""]}`)},
		{"trailing json value", http.StatusOK, []byte(`{"success":true}{"extra":1}`)},
		{"trailing garbage", http.StatusOK, []byte(`{"success":true} trailing`)},
		{"invalid challenge_ts format", http.StatusOK, []byte(`{"success":true,"challenge_ts":"not-a-timestamp"}`)},
		{"non-string challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":12345}`)},
		{"non-string hostname", http.StatusOK, []byte(`{"success":true,"hostname":123}`)},
		{"non-string action", http.StatusOK, []byte(`{"success":true,"action":true}`)},
		{"non-string cdata", http.StatusOK, []byte(`{"success":true,"cdata":[]}`)},
		{"non-object metadata array", http.StatusOK, []byte(`{"success":true,"metadata":[]}`)},
		{"non-object metadata string", http.StatusOK, []byte(`{"success":true,"metadata":"x"}`)},
		{"comma fraction in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28T15:14:00,5Z"}`)},
		{"lowercase z in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28T15:14:00z"}`)},
		{"lowercase t in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28t15:14:00Z"}`)},
		{"space instead of T in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28 15:14:00Z"}`)},
		{"offset without colon in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28T15:14:00+0200"}`)},
		{"newline at end of challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28T15:14:00Z\n"}`)},
		{"24-hour offset in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28T15:14:00+24:00"}`)},
		{"60-minute offset in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28T15:14:00+00:60"}`)},
		{"negative 24-hour offset in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28T15:14:00-24:00"}`)},
		{"negative 60-minute offset in challenge_ts", http.StatusOK, []byte(`{"success":true,"challenge_ts":"2022-02-28T15:14:00-00:60"}`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resp, err := turnstile.ParseResponse(tc.status, tc.body)
			if !errors.Is(err, turnstile.ErrUnavailable) {
				t.Fatalf("expected ErrUnavailable, got err=%v resp=%v", err, resp)
			}
			if resp.Success() {
				t.Fatal("expected Success() == false")
			}
			if !slices.Equal(turnstile.Codes(err), []turnstile.ErrorCode{turnstile.InternalError}) {
				t.Errorf("Codes = %v, want [internal-error]", turnstile.Codes(err))
			}
		})
	}
}

// TestParseResponseOptionalFields checks the spellings ParseResponse accepts
// for the optional fields: each as null, challenge_ts also as an empty
// string, error-codes left out, and the widest offsets RFC 3339 allows.
func TestParseResponseOptionalFields(t *testing.T) {
	t.Parallel()

	for _, ts := range []string{"2022-02-28T15:14:00+23:59", "2022-02-28T15:14:00-00:00", "2022-02-28T15:14:00.5Z"} {
		resp, err := turnstile.ParseResponse(http.StatusOK, []byte(`{"success":true,"challenge_ts":"`+ts+`"}`))
		if err != nil || !resp.Success() || resp.ChallengeTS().IsZero() {
			t.Errorf("challenge_ts %q: err = %v, challenge_ts = %v, want it accepted", ts, err, resp.ChallengeTS())
		}
	}

	resp, err := turnstile.ParseResponse(http.StatusOK,
		[]byte(`{"success":true,"challenge_ts":null,"hostname":null,"action":null,"cdata":null,"metadata":null}`))
	if err != nil || !resp.Success() || !resp.ChallengeTS().IsZero() || resp.Hostname() != "" ||
		resp.Action() != "" || resp.CData() != "" || resp.Metadata() != nil {
		t.Fatalf("null optional fields: err = %v, resp = %v", err, resp)
	}
	resp, err = turnstile.ParseResponse(http.StatusOK, []byte(`{"success":true,"challenge_ts":""}`))
	if err != nil || !resp.Success() || !resp.ChallengeTS().IsZero() {
		t.Fatalf("empty challenge_ts: err = %v, challenge_ts = %v, want it read as absent", err, resp.ChallengeTS())
	}
	if _, err := turnstile.ParseResponse(http.StatusOK, []byte(`{"success":true,"error-codes":null}`)); !errors.Is(err, turnstile.ErrUnavailable) {
		t.Fatalf("error-codes null: err = %v, want ErrUnavailable", err)
	}
}

func TestResponseConstructorsAccessorsAndSerialization(t *testing.T) {
	t.Parallel()

	// Zero value fails closed.
	var zero turnstile.Response
	if zero.Success() {
		t.Fatal("zero Response must have Success() == false")
	}

	// SuccessResponse matches PHP SiteverifyResponse::success().
	ok := turnstile.SuccessResponse()
	if !ok.Success() || len(ok.ErrorCodes()) != 0 {
		t.Fatalf("unexpected SuccessResponse: %+v", ok)
	}
	okMap := ok.ToMap()
	if okMap["success"] != true {
		t.Errorf("ToMap success = %v", okMap["success"])
	}
	if codes, _ := okMap["error-codes"].([]string); len(codes) != 0 {
		t.Errorf("ToMap error-codes = %v", okMap["error-codes"])
	}
	okJSON, err := json.Marshal(ok)
	if err != nil {
		t.Fatalf("Marshal success: %v", err)
	}
	if string(okJSON) != `{"success":true,"error-codes":[]}` {
		t.Errorf("Marshal success = %s", string(okJSON))
	}

	// FailureResponse matches PHP SiteverifyResponse::failure($codes).
	fail := turnstile.FailureResponse(turnstile.InvalidInputResponse, turnstile.BadRequest)
	if fail.Success() {
		t.Fatal("expected FailureResponse.Success() == false")
	}
	gotCodes := fail.ErrorCodes()
	if !slices.Equal(gotCodes, []turnstile.ErrorCode{turnstile.InvalidInputResponse, turnstile.BadRequest}) {
		t.Errorf("ErrorCodes = %v", gotCodes)
	}
	// Mutating returned slice must not affect Response.
	gotCodes[0] = turnstile.InternalError
	if fail.ErrorCodes()[0] != turnstile.InvalidInputResponse {
		t.Error("ErrorCodes() aliased internal slice")
	}
	failJSON, err := json.Marshal(fail)
	if err != nil {
		t.Fatalf("Marshal failure: %v", err)
	}
	if string(failJSON) != `{"success":false,"error-codes":["invalid-input-response","bad-request"]}` {
		t.Errorf("Marshal failure = %s", string(failJSON))
	}

	// NewResponse fails closed when success=true is paired with error codes,
	// and keeps the codes; PHP keeps success true.
	contradictory := turnstile.NewResponse(true, turnstile.BadRequest)
	if contradictory.Success() || !slices.Equal(contradictory.ErrorCodes(), []turnstile.ErrorCode{turnstile.BadRequest}) {
		t.Fatalf("NewResponse(true, codes...) = success %t codes %q, want a failure that keeps the codes",
			contradictory.Success(), contradictory.ErrorCodes())
	}

	// Codes(nil) == nil; Codes(other) == [InternalError].
	if turnstile.Codes(nil) != nil {
		t.Errorf("Codes(nil) = %v, want nil", turnstile.Codes(nil))
	}
	if !slices.Equal(turnstile.Codes(errors.New("boom")), []turnstile.ErrorCode{turnstile.InternalError}) {
		t.Errorf("Codes(other) = %v", turnstile.Codes(errors.New("boom")))
	}
}
