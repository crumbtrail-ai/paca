// This file is the app's own part of its request recorder, for the live app and for the
// private copy a check starts.
//
//   - On the live app every answer to a recorded request says who was signed in, in one header.
//     The recorder takes that header off again, so callers never see it.
//   - On a private copy, during a check, a recorded request runs as the person who made it. That
//     needs a key in CRUMBTRAIL_REPLAY_KEY, which the live app never has, and a mark that a check
//     writes into the database of its copy. Without both, nothing here lets anybody in.
//   - A request that an API key let in says the id of the key's row as well, never the key. On a
//     private copy the same request is let in with that row again, as no recording holds the key.
//
// Nothing is stored, nobody is called, and a failure in here never fails a request.
package middleware

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"

	accountdom "github.com/Paca-AI/api/internal/domain/account"
	domainauth "github.com/Paca-AI/api/internal/domain/auth"
)

var (
	crumbtrailLiveID   = regexp.MustCompile("^[0-9a-f]{1,16}\\.[0-9]{1,20}$")
	crumbtrailReplayID = regexp.MustCompile("^s\\.[0-9]{1,18}$")

	crumbtrailCopy struct {
		key  string
		db   *sqlx.DB
		seen atomic.Bool // a yes is remembered, a no is asked again
	}
)

// UseCrumbtrail names the database that holds the mark of a private copy. Call it once, before
// the server starts.
func UseCrumbtrail(db *sqlx.DB) {
	key := os.Getenv("CRUMBTRAIL_REPLAY_KEY")
	if key != "" {
		slog.Error("CRITICAL: CRUMBTRAIL_REPLAY_KEY is set. It belongs on the private copy of a check only, never on a live app.")
	}
	if len(key) >= 32 {
		crumbtrailCopy.key, crumbtrailCopy.db = key, db
	}
}

func crumbtrailID(r *http.Request) string {
	all := strings.Split(strings.Join(r.Header.Values("X-Crumbtrail-Request"), ","), ",")
	return strings.TrimSpace(all[len(all)-1])
}

// crumbtrailNames tells the recorder who r is authenticated as.
func crumbtrailNames(w http.ResponseWriter, r *http.Request) {
	id := crumbtrailID(r)
	if !crumbtrailLiveID.MatchString(id) && (crumbtrailCopy.key == "" || !crumbtrailReplayID.MatchString(id) || !crumbtrailOnCopy(r.Context())) {
		return
	}
	if p, ok := PrincipalFrom(r); ok {
		who := p.AccountID.String()
		if key, ok := r.Context().Value(crumbtrailKey{}).(uuid.UUID); ok {
			who += " #" + key.String()
		}
		w.Header().Set("X-Crumbtrail-User", who)
	}
}

type crumbtrailKey struct{}

// crumbtrailKeyUsed notes the row of the API key that let r in.
func crumbtrailKeyUsed(r *http.Request, id uuid.UUID) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), crumbtrailKey{}, id))
}

// crumbtrailOnCopy reports whether the app's own database holds the mark of this key.
func crumbtrailOnCopy(ctx context.Context) bool {
	if crumbtrailCopy.seen.Load() {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	digest := sha256.Sum256([]byte(crumbtrailCopy.key))
	var one int
	err := crumbtrailCopy.db.GetContext(ctx, &one, "select 1 from crumbtrail_scan.copy_mark where key_digest = $1", hex.EncodeToString(digest[:]))
	if err == nil {
		crumbtrailCopy.seen.Store(true)
	}
	return err == nil
}

// crumbtrailRunAs authenticates a request of a check as the account it names, for this one
// request. No session is made.
func crumbtrailRunAs(r *http.Request) (*http.Request, bool) {
	if crumbtrailCopy.key == "" || !crumbtrailReplayID.MatchString(crumbtrailID(r)) ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Crumbtrail-Replay-Key")), []byte(crumbtrailCopy.key)) != 1 {
		return r, false
	}
	name, row, byKey := strings.Cut(r.Header.Get("X-Crumbtrail-Run-As"), "#")
	id, err := uuid.Parse(strings.TrimSpace(name))
	if err != nil || !crumbtrailOnCopy(r.Context()) {
		return r, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if byKey {
		// As ever: a key that is revoked, out of date or somebody else's lets nobody in.
		var key struct {
			ID   uuid.UUID `db:"id"`
			Kind string    `db:"kind"`
		}
		if err := crumbtrailCopy.db.GetContext(ctx, &key, `
			SELECT k.id, a.kind FROM api_keys k JOIN accounts a ON a.id = k.account_id
			WHERE k.id::text = $1 AND k.account_id = $2 AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now()) AND a.deleted_at IS NULL`,
			strings.TrimSpace(row), id); err != nil {
			return r, false
		}
		p := Principal{AccountID: id, Kind: accountdom.Kind(key.Kind), Method: MethodAPIKey}
		return withPrincipal(crumbtrailKeyUsed(r, key.ID), p, nil), true
	}
	var who struct {
		Kind               string `db:"kind"`
		Username           string `db:"username"`
		MustChangePassword bool   `db:"must_change_password"`
	}
	if err := crumbtrailCopy.db.GetContext(ctx, &who, `
		SELECT a.kind, COALESCE(u.username, '') AS username, COALESCE(u.must_change_password, false) AS must_change_password
		FROM accounts a LEFT JOIN users u ON u.id = a.id
		WHERE a.id = $1 AND a.deleted_at IS NULL`, id); err != nil {
		return r, false
	}
	p := Principal{AccountID: id, Kind: accountdom.Kind(who.Kind), Method: MethodAPIKey}
	if p.Kind == accountdom.KindUser {
		p.Method = MethodSession
	}
	return withPrincipal(r, p, &domainauth.Claims{
		RegisteredClaims:   jwt.RegisteredClaims{Subject: id.String()},
		Username:           who.Username,
		Kind:               "access",
		MustChangePassword: who.MustChangePassword,
	}), true
}
