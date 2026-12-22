//go:build windows

// fespeed combines several internet sources (Ethernet, a USB-tethered phone,
// a Wi-Fi dongle) into one: every new connection goes through the source that
// suits it best, and a dead source is bypassed within seconds.
//
// One binary, several modes:
//
//	fespeed.exe                 window and tray icon
//	fespeed.exe --tray          tray icon only (autostart)
//	fespeed.exe svc             Windows service entry point (started by SCM)
//	fespeed.exe run ...         engine in a console window (needs administrator rights)
//	fespeed.exe install         install or update the service (needs administrator rights)
//	fespeed.exe uninstall       remove the service
//	fespeed.exe start           start the service
//	fespeed.exe metrics fix     give the primary source metric 10, others 100
//	fespeed.exe metrics restore restore the saved interface metrics
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/gui"
	"github.com/flopsy2iqq/fespeed/internal/install"
	"github.com/flopsy2iqq/fespeed/internal/svc"
)

// build is set at link time: -ldflags "-X main.build=1.0.0".
var build = "dev"

func main() {
	mode := ""
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	var err error
	switch mode {
	case "svc":
		err = svc.Run(build)
	case "run":
		err = runConsole(os.Args[2:])
	case "install":
		err = elevated(mode, func() error {
			exe, e := os.Executable()
			if e != nil {
				return e
			}
			return installOrUpdate(exe)
		})
	case "uninstall":
		err = elevated(mode, uninstall)
	case "start":
		err = elevated(mode, startOrRestart)
	case "metrics":
		err = elevated(mode, func() error { return metrics(os.Args[2:]) })
	case "", "--tray":
		if svc.IsService() {
			err = svc.Run(build)
			break
		}
		err = gui.Run(build, mode == "--tray")
	case "-h", "--help", "help":
		attachConsole()
		fmt.Println(usage)
		return
	default:
		attachConsole()
		fmt.Fprintf(os.Stderr, "неизвестная команда %q\n\n%s\n", mode, usage)
		os.Exit(2)
	}
	if err != nil {
		attachConsole()
		fmt.Fprintln(os.Stderr, "fespeed:", err)
		code := 1
		var ec interface{ ExitCode() int }
		if errors.As(err, &ec) {
			code = ec.ExitCode()
		}
		os.Exit(code)
	}
}

const usage = `fespeed — объединение интернет-источников.

  fespeed.exe                    окно и значок в трее
  fespeed.exe run [параметры]    движок в консоли (нужны права администратора)
      --source <имя или GUID>    источник; можно повторять (по умолчанию — из настроек)
      --primary <имя или GUID>   основной источник
      --for <длительность>       остановиться через это время, например 60s
      --log <файл>               дополнительно писать журнал в файл
  fespeed.exe install            установить или обновить службу
  fespeed.exe uninstall          удалить службу
  fespeed.exe start              запустить службу
  fespeed.exe metrics fix        метрика 10 основному источнику, 100 остальным
  fespeed.exe metrics restore    вернуть сохранённые метрики`

// elevated runs an administrative command with a console attached (visible
// when started from a terminal) and records a failure for the GUI, which
// starts these commands hidden through UAC.
func elevated(mode string, fn func() error) error {
	attachConsole()
	err := fn()
	install.RecordElevatedError(mode, err)
	return err
}

// The service control calls; tests replace them.
var (
	queryService   = install.QueryState
	stopService    = install.Stop
	startService   = install.Start
	installService = install.Install
	secureDataDir  = func() error { return config.EnsureSecureDataDir(config.DataDir()) }
)

// installOrUpdate installs or updates the service and starts it. It refuses
// while a run console is active, before the service is stopped or changed.
func installOrUpdate(exe string) error {
	if err := refuseWhileRunActive(); err != nil {
		return err
	}
	// Secure %ProgramData%\fespeed before the service writes there (spec 11).
	if err := secureDataDir(); err != nil {
		return err
	}
	return installService(exe)
}

// startOrRestart starts the service, or restarts it when it is running but
// the window found it unresponsive (spec 8). It refuses while a run console
// is active.
func startOrRestart() error {
	if err := refuseWhileRunActive(); err != nil {
		return err
	}
	if st, _, err := queryService(); err == nil && st == install.Running {
		if err := stopService(); err != nil {
			return err
		}
	}
	return startService()
}
