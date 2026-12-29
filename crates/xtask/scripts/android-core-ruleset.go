// SPDX-License-Identifier: GPL-3.0-or-later
// T260 — added to the core's Android library by build-android-core.sh: the phone has no core program to run, so it
// could not compile its block list, and reading the list as text took seconds on every connect.
package libbox

import (
	"bufio"
	"os"
	"runtime/debug"

	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// CompileNames writes a list of names, one per line, in the core's compiled form: each name, and everything under
// it. The output appears whole or not at all.
func CompileNames(sourcePath string, outputPath string) error {
	err := compileNames(sourcePath, outputPath)
	// Compiling is a once-a-day burst: hand the memory back instead of holding it beside the tunnel. After the call
	// returns, so that nothing of it is still in use.
	debug.FreeOSMemory()
	return err
}

func compileNames(sourcePath string, outputPath string) error {
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	rule := option.HeadlessRule{Type: C.RuleTypeDefault}
	lines := bufio.NewScanner(source)
	for lines.Scan() {
		if name := lines.Text(); name != "" {
			rule.DefaultOptions.DomainSuffix = append(rule.DefaultOptions.DomainSuffix, name)
		}
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if len(rule.DefaultOptions.DomainSuffix) == 0 {
		return E.New("the list holds no names")
	}
	part := outputPath + ".part"
	file, err := os.Create(part)
	if err != nil {
		return err
	}
	err = srs.Write(file, option.PlainRuleSet{Rules: []option.HeadlessRule{rule}}, C.RuleSetVersion3)
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(part)
		return err
	}
	return os.Rename(part, outputPath)
}
