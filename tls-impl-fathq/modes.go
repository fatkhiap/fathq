package main

import "p1/tlsimpl/hedge"

// modeByName maps the command-line and JSON names to the randomness modes.
func modeByName(name string) hedge.Mode {
	switch name {
	case "honest":
		return hedge.ModeHonest
	case "weak":
		return hedge.ModeWeak
	case "rfc8937":
		return hedge.ModeRFC8937
	case "static":
		return hedge.ModeStatic
	case "qsh":
		return hedge.ModeQSH
	case "fathq":
		return hedge.ModeFATHQ
	}
	panic("unknown mode: " + name)
}
