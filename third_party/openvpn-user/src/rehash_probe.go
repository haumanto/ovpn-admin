package src

// LOCAL PATCH (ovpn-admin), seventh modification: the write probe ("rehash-probe") and the shared write helper.
//
// The panel judges "the hook can write its spool and its report" from its own side: its mount and its user table. The case it
// cannot see is a hook that cannot write although both directories look right (two containers that disagree on who nobody
// is, a read-only mount in the openvpn container only, a refused system call). This command asks the question from the hook's
// side. The start script of the openvpn container runs it as root, once a minute (setup/rehash-probe.sh). It first becomes the
// user and group OpenVPN drops to, and ends with an error when it cannot. Then, in the spool directory and in the report
// directory, it writes one small file through writeFileAtomic (the helper the spool writer and the report writer use, so it
// makes the system calls the hook makes) under the fixed name ".tmp-probe", and removes it. It prints one line:
//
//	openvpn-user: rehash probe user=<number> spool=ok|fail report=ok|fail
//
// It touches no row of users.db, no entry and no report. The applier skips every file that starts with ".tmp-"
// (spoolTempPrefix), and the panel opens a report only under an account's file name, so a probe file is never an entry and
// never a report. The result is written by the caller as root; this command writes no record of its own.

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// probeFileName is the final name of the probe file. It starts with the prefix the applier skips.
const probeFileName = spoolTempPrefix + "probe"

// idOf resolves a user or group name to a number. A name that is all digits and unknown is taken as the number.
func idOf(name string, lookup func(string) (string, error)) (int, error) {
	s, err := lookup(name)
	if err != nil {
		n, aerr := strconv.Atoi(name)
		if aerr != nil || n < 0 {
			return 0, err
		}
		return n, nil
	}
	return strconv.Atoi(s)
}

// BecomeUser drops the process to the given user and group: supplementary groups first, then the group, then the user. It
// returns an error when it cannot, and the caller must not write anything then. A process that already is that user and
// group needs no privilege and changes nothing.
func BecomeUser(userName, groupName string) error {
	uid, err := idOf(userName, func(n string) (string, error) {
		u, err := user.Lookup(n)
		if err != nil {
			return "", err
		}
		return u.Uid, nil
	})
	if err != nil {
		return fmt.Errorf("cannot find the user %q: %w", userName, err)
	}
	gid, err := idOf(groupName, func(n string) (string, error) {
		g, err := user.LookupGroup(n)
		if err != nil {
			return "", err
		}
		return g.Gid, nil
	})
	if err != nil {
		return fmt.Errorf("cannot find the group %q: %w", groupName, err)
	}
	if os.Getuid() == uid && os.Geteuid() == uid && os.Getgid() == gid && os.Getegid() == gid {
		return nil
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("cannot drop the supplementary groups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("cannot become the group %q: %w", groupName, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("cannot become the user %q: %w", userName, err)
	}
	if os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != gid || os.Getegid() != gid {
		return fmt.Errorf("still not the user %q and the group %q after dropping to them", userName, groupName)
	}
	return nil
}

// probeDir writes the probe file into dir and removes it. Only both steps together are "ok".
func probeDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("no directory")
	}
	if err := writeFileAtomic(dir, probeFileName, []byte("probe\n")); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, probeFileName))
}

// RehashProbeLine runs the probe in the current process, as whoever it is now, and returns the one line it prints.
func RehashProbeLine(spoolDir, reportDir string) string {
	word := func(err error) string {
		if err != nil {
			return "fail"
		}
		return "ok"
	}
	spool := word(probeDir(spoolDir))
	report := word(probeDir(reportDir))
	return fmt.Sprintf("openvpn-user: rehash probe user=%d spool=%s report=%s", os.Geteuid(), spool, report)
}
