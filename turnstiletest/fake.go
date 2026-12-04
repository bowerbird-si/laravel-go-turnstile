package turnstiletest

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/bowerbird-si/laravel-go-turnstile"
)

// DummyToken is Cloudflare's documented dummy Turnstile response token.
//
// PHP equivalent: Turnstile::dummy() / ClientInterface::RESPONSE_DUMMY_TOKEN.
const DummyToken = turnstile.DummyToken

// Call records one verification attempt observed by a [*Fake].
type Call struct {
	Token  string
	Params turnstile.VerifyParams
}

type outcomeMode uint8

const (
	modePass outcomeMode = iota
	modeFail
	modeExpire
	modeRespond
)

// Fake is an in-memory Turnstile verifier safe for concurrent use across
// goroutines and t.Parallel() tests.
//
// Its zero value is ready to use and passes every well-formed token. Pass, Fail,
// Expire, and Respond are mutually exclusive: the most recent call determines
// subsequent verification results (fixing PHP's FakeClient::expired()->pass()
// state retention bug).
//
// PHP equivalent: RyanChandler\LaravelCloudflareTurnstile\Testing\FakeClient.
type Fake struct {
	mu           sync.Mutex
	mode         outcomeMode
	failCodes    []turnstile.ErrorCode
	customResp   turnstile.Response
	customErr    error
	recordedCall []Call
}

// New returns a Fake configured to pass well-formed tokens.
//
// PHP equivalent: Turnstile::fake().
func New() *Fake {
	return &Fake{mode: modePass}
}

// Pass configures f to pass subsequent well-formed tokens and returns f for chaining.
// Unlike PHP's FakeClient::pass(), Pass clears any earlier Fail, Expire, or Respond state.
//
// PHP equivalent: FakeClient::pass().
func (f *Fake) Pass() *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = modePass
	f.failCodes = nil
	f.customResp = turnstile.Response{}
	f.customErr = nil
	return f
}

// Fail configures f to reject subsequent tokens with codes (defaulting to
// [turnstile.InvalidInputResponse]) and returns f for chaining.
//
// PHP equivalent: FakeClient::fail().
func (f *Fake) Fail(codes ...turnstile.ErrorCode) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = modeFail
	if len(codes) == 0 {
		f.failCodes = []turnstile.ErrorCode{turnstile.InvalidInputResponse}
	} else {
		f.failCodes = slices.Clone(codes)
	}
	f.customResp = turnstile.Response{}
	f.customErr = nil
	return f
}

// Expire configures f to reject subsequent tokens with
// [turnstile.TimeoutOrDuplicate] and returns f for chaining.
//
// PHP equivalent: FakeClient::expired().
func (f *Fake) Expire() *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = modeExpire
	f.failCodes = nil
	f.customResp = turnstile.Response{}
	f.customErr = nil
	return f
}

// Respond configures f to return the scripted response and error for subsequent
// well-formed tokens, allowing tests to exercise specific metadata or claim
// mismatches.
func (f *Fake) Respond(resp turnstile.Response, err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = modeRespond
	f.failCodes = nil
	f.customResp = resp
	f.customErr = err
	return f
}

// Dummy returns [DummyToken].
//
// PHP equivalent: FakeClient::dummy().
func (*Fake) Dummy() string {
	return DummyToken
}

// IsTurnstileTestFake marks Fake as a test-only verifier so the Laravel adapter
// refuses to boot it in production environments.
func (*Fake) IsTurnstileTestFake() bool {
	return true
}

// Verify checks token locally using the same rules as [*turnstile.Client],
// records the call, and returns the configured fake outcome.
//
// PHP equivalent: FakeClient::siteverify(string $response).
func (f *Fake) Verify(ctx context.Context, token string, opts ...turnstile.VerifyOption) (turnstile.Response, error) {
	if f == nil {
		return turnstile.FailureResponse(turnstile.InternalError),
			turnstile.NewVerifyError(turnstile.ErrUnavailable, turnstile.InternalError)
	}
	if ctx != nil && ctx.Err() != nil {
		return turnstile.FailureResponse(turnstile.InternalError),
			turnstile.NewVerifyError(turnstile.ErrUnavailable, turnstile.InternalError)
	}
	if err := turnstile.ValidateToken(token); err != nil {
		return turnstile.FailureResponse(turnstile.Codes(err)...), err
	}
	params, err := turnstile.ResolveVerifyOptions(opts...)
	if err != nil {
		code := turnstile.BadRequest
		if errors.Is(err, turnstile.ErrInvalidOption) {
			code = turnstile.InternalError
		}
		return turnstile.FailureResponse(code), turnstile.NewVerifyError(err, code)
	}

	f.mu.Lock()
	f.recordedCall = append(f.recordedCall, Call{
		Token: token,
		Params: turnstile.VerifyParams{
			RemoteIP:       params.RemoteIP,
			IdempotencyKey: params.IdempotencyKey,
			HasHostnames:   params.HasHostnames,
			Expectations: turnstile.Expectations{
				Hostnames: slices.Clone(params.Expectations.Hostnames),
				Action:    params.Expectations.Action,
				CData:     params.Expectations.CData,
			},
		},
	})
	mode := f.mode
	codes := slices.Clone(f.failCodes)
	customResp := f.customResp
	customErr := f.customErr
	f.mu.Unlock()

	switch mode {
	case modePass:
		resp := turnstile.SuccessResponse()
		if len(params.Expectations.Hostnames) > 0 {
			resp = resp.WithHostname(params.Expectations.Hostnames[0])
		}
		if params.Expectations.Action != "" {
			resp = resp.WithAction(params.Expectations.Action)
		}
		if params.Expectations.CData != "" {
			resp = resp.WithCData(params.Expectations.CData)
		}
		return resp, nil

	case modeFail:
		if len(codes) == 0 {
			codes = []turnstile.ErrorCode{turnstile.InvalidInputResponse}
		}
		return turnstile.FailureResponse(codes...), turnstile.NewVerifyError(turnstile.ErrRejected, codes...)

	case modeExpire:
		return turnstile.FailureResponse(turnstile.TimeoutOrDuplicate),
			turnstile.NewVerifyError(turnstile.ErrRejected, turnstile.TimeoutOrDuplicate)

	case modeRespond:
		if customErr != nil {
			if customResp.Success() {
				return turnstile.FailureResponse(turnstile.Codes(customErr)...), customErr
			}
			return customResp, customErr
		}
		if err := turnstile.CheckExpectations(customResp, params.Expectations); err != nil {
			if !customResp.Success() {
				return customResp, err
			}
			return turnstile.FailureResponse(turnstile.ResponseMismatch), err
		}
		return customResp, nil

	default:
		return turnstile.FailureResponse(turnstile.InternalError),
			turnstile.NewVerifyError(turnstile.ErrUnavailable, turnstile.InternalError)
	}
}

// Tokens returns a copy of the tokens passed to Verify in call order.
func (f *Fake) Tokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.recordedCall))
	for i, c := range f.recordedCall {
		out[i] = c.Token
	}
	return out
}

// Calls returns a defensive copy of every call recorded by Verify in order.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Call, len(f.recordedCall))
	for i, c := range f.recordedCall {
		out[i] = Call{
			Token: c.Token,
			Params: turnstile.VerifyParams{
				RemoteIP:       c.Params.RemoteIP,
				IdempotencyKey: c.Params.IdempotencyKey,
				HasHostnames:   c.Params.HasHostnames,
				Expectations: turnstile.Expectations{
					Hostnames: slices.Clone(c.Params.Expectations.Hostnames),
					Action:    c.Params.Expectations.Action,
					CData:     c.Params.Expectations.CData,
				},
			},
		}
	}
	return out
}

// Reset clears recorded calls without changing the configured outcome mode.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recordedCall = nil
}
