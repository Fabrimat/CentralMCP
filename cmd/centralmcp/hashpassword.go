package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/config"
)

// hashPassword reads a password, one line, from in and prints its bcrypt
// hash for CENTRALMCP_ADMIN_PASSWORD_HASH. The password is never an
// argument, so it stays out of the shell history and the process list.
func hashPassword(in io.Reader, out io.Writer) error {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	password := strings.TrimRight(line, "\r\n")
	h, err := config.HashPassword(password)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, h)
	return err
}
