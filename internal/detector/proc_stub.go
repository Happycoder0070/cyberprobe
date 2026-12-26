//go:build !linux

package detector

func listProcesses() []ProcInfo {
	return nil
}
