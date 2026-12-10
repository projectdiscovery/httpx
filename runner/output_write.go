package runner

import (
	"fmt"
	"os"

	"github.com/projectdiscovery/gologger"
	fileutil "github.com/projectdiscovery/utils/file"
)

// Err returns the first error that kept RunEnumeration from saving results.
func (r *Runner) Err() error {
	r.outputErrMu.Lock()
	defer r.outputErrMu.Unlock()
	return r.outputErr
}

func (r *Runner) setOutputError(err error) {
	gologger.Error().Msgf("%s", err)
	r.outputErrMu.Lock()
	if r.outputErr == nil {
		r.outputErr = err
	}
	r.outputErrMu.Unlock()
	r.Interrupt()
}

func (r *Runner) writeOutput(file **os.File, data string) {
	if *file == nil {
		return
	}
	if _, err := (*file).WriteString(data); err != nil {
		r.setOutputError(fmt.Errorf("could not write output file '%s': %w", (*file).Name(), err))
		*file = nil
	}
}

func (r *Runner) closeOutput(file *os.File) {
	if err := file.Close(); err != nil {
		r.setOutputError(fmt.Errorf("could not close output file '%s': %w", file.Name(), err))
	}
}

func writeResultFile(dir, path string, data []byte) error {
	if err := fileutil.CreateFolder(dir); err != nil {
		return fmt.Errorf("could not create directory '%s': %w", dir, err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("could not write file '%s': %w", path, err)
	}
	return nil
}
