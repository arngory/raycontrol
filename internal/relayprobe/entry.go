package relayprobe

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"

	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
)

// maxEntryUsers bounds the entry's users file: three passwords (current,
// next, previous) of 16384 users, under naive's 8 MiB a file.
const maxEntryUsers = 3 * 16384

// entryName is a password's name as the exit gives it (store.CredentialName):
// u<id>-<16 hex digits>.
var entryName = regexp.MustCompile(`^u[1-9][0-9]{0,18}-[0-9a-f]{16}$`)

// entryUsers is the users file of the relay's entry (relay-entry-v1 §5):
// naive's, each password's SHA-256 (hex) to its name. Nil e (the exit
// does not let the entry run, or no longer knows the relay) is nobody.
// A part that does not hold together is an error, and nobody too: the
// file is written either way, so that the entry never keeps users the
// exit took away.
func entryUsers(e *perimeterv1.RelayEntry) (map[string]string, error) {
	out := map[string]string{}
	if e == nil {
		return out, nil
	}
	if len(e.Users) > maxEntryUsers {
		return map[string]string{}, fmt.Errorf("%d passwords, at most %d", len(e.Users), maxEntryUsers)
	}
	for _, u := range e.Users {
		if len(u.Hash) != 32 || !entryName.MatchString(u.Name) {
			return map[string]string{}, errors.New("a password's hash or name is not as the exit writes them")
		}
		out[hex.EncodeToString(u.Hash)] = u.Name
	}
	return out, nil
}

// writeEntry writes the entry's users file (EntryUsers) from the exit's
// part, aside and then renamed: its time is when the part came, by this
// host's clock, which the entry counts its 24 hours from (§6). The group
// may read it: the entry's user is in it.
func (s *Server) writeEntry(e *perimeterv1.RelayEntry) error {
	if s.EntryUsers == "" {
		return nil
	}
	users, perr := entryUsers(e)
	b, err := json.Marshal(users)
	if err != nil {
		return err
	}
	tmp := s.EntryUsers + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil { //nolint:gosec // G306: the entry's user reads it through the group
		return err
	}
	if err := os.Chmod(tmp, 0o640); err != nil { //nolint:gosec // G302: as above, past the umask
		return err
	}
	if err := os.Rename(tmp, s.EntryUsers); err != nil {
		return err
	}
	return perr
}
