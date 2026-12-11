package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestDefenseDemo(t *testing.T) {
	var out, diagnostics bytes.Buffer
	code := runCLI(&out, &diagnostics, []string{"-bits=16", "-test=ss", "-message=Привет"})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
	for _, line := range []string{"НОД(48, 18)", "Безу:", "Лежандр(3/7) = -1", "Якоби(12/35) = 1", "φ(187): 160, 160, 160", "λ(187) = 80", "Ферма: прошёл", "Соловей–Штрассен: прошёл", "Миллер–Рабин: составное", "5 → 15 → 5", "Прошёл проверки параметров: да", "Новый модуль:", "Расшифровано: Привет"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("missing line %q in %s", line, &out)
		}
	}
}

type brokenOutput struct{}

func (brokenOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestCLIReportsBrokenOutput(t *testing.T) {
	var diagnostics bytes.Buffer
	code := runCLI(brokenOutput{}, &diagnostics, []string{"-bits=16"})
	if code != 1 || !strings.Contains(diagnostics.String(), "closed pipe") {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
}

func TestCLIRejectsUnknownTest(t *testing.T) {
	var out, diagnostics bytes.Buffer
	if code := runCLI(&out, &diagnostics, []string{"-test=other"}); code == 0 || !strings.Contains(diagnostics.String(), "неизвестный тест") {
		t.Fatalf("exit %d: %s", code, &diagnostics)
	}
}
