//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/install"
	"github.com/flopsy2iqq/fespeed/internal/links"
	"github.com/flopsy2iqq/fespeed/internal/sysconf"
)

// metrics implements "metrics fix" and "metrics restore" (spec 8, 11).
func metrics(args []string) error {
	if len(args) != 1 {
		return errors.New("нужно: metrics fix или metrics restore")
	}
	if !isElevated() {
		return errors.New("нужны права администратора")
	}
	if err := config.EnsureSecureDataDir(config.DataDir()); err != nil {
		return err
	}
	restorePath := filepath.Join(config.DataDir(), "restore.json")
	switch args[0] {
	case "restore":
		return sysconf.RestoreMetrics(restorePath)
	case "fix":
	default:
		return fmt.Errorf("неизвестное действие %q", args[0])
	}

	cfg, err := config.NewStore(config.DefaultPath()).Load()
	if err != nil {
		return err
	}
	infos, err := links.List()
	if err != nil {
		return err
	}
	found, _ := links.Resolve(cfg.Sources, infos)
	var primary uint64
	var others []uint64
	for _, s := range cfg.Sources {
		info, ok := found[s.GUID]
		if !ok || !s.Enabled {
			continue
		}
		if s.Primary {
			primary = info.LUID
		} else {
			others = append(others, info.LUID)
		}
	}
	if primary == 0 {
		return errors.New("основной источник не найден: выберите источники в окне fespeed")
	}
	return sysconf.FixMetrics(primary, others, restorePath)
}

// uninstall restores interface metrics (spec 10) and removes the service.
func uninstall() error {
	if !isElevated() {
		return errors.New("нужны права администратора")
	}
	restorePath := filepath.Join(config.DataDir(), "restore.json")
	if err := config.EnsureSecureDataDir(config.DataDir()); err != nil {
		fmt.Fprintln(os.Stderr, "fespeed: папка данных небезопасна, метрики не восстановлены:", err)
	} else if err := sysconf.RestoreMetrics(restorePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "fespeed: метрики не восстановлены:", err)
	}
	return install.Uninstall()
}
