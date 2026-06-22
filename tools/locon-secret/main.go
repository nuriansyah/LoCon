package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

const apiVersion = "locon.lokatra.io/v1"

type Manifest struct {
	APIVersion string                `yaml:"apiVersion"`
	Kind       string                `yaml:"kind"`
	Metadata   map[string]string     `yaml:"metadata"`
	Data       map[string]string     `yaml:"data,omitempty"`
	Files      map[string]SecretFile `yaml:"files,omitempty"`
	Spec       ReleaseSpec           `yaml:"spec,omitempty"`
}

type SecretFile struct {
	Mode  string `yaml:"mode"`
	Value string `yaml:"value"`
}

type ReleaseSpec struct {
	Image string `yaml:"image"`
	Tag   string `yaml:"tag"`
}

type SecretGenerateOptions struct {
	InputEnv    string
	Output      string
	Name        string
	Service     string
	Environment string
	Encrypt     bool
	KeysFile    string
}

type SecretValidateOptions struct {
	File string
}

type EnvRenderOptions struct {
	ConfigPath      string
	SecretsPath     string
	ReleasePath     string
	OutputEnv       string
	OutputSecretDir string
}

func main() {
	rootCmd := &cobra.Command{
		Use:   "locon",
		Short: "LoCon deployment helper",
	}

	secretCmd := &cobra.Command{
		Use:   "secret",
		Short: "Manage LoCon SOPS secrets",
	}

	envCmd := &cobra.Command{
		Use:   "env",
		Short: "Render LoCon runtime env files",
	}

	secretCmd.AddCommand(newSecretGenerateCmd())
	secretCmd.AddCommand(newSecretValidateCmd())
	envCmd.AddCommand(newEnvRenderCmd())

	rootCmd.AddCommand(secretCmd)
	rootCmd.AddCommand(envCmd)

	if err := rootCmd.Execute(); err != nil {
		exitErr(err.Error())
	}
}

func newSecretGenerateCmd() *cobra.Command {
	opts := &SecretGenerateOptions{}

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate secrets.yaml from a secret-only .env file",
		RunE: func(cmd *cobra.Command, args []string) error {
			return secretGenerate(*opts)
		},
	}

	cmd.Flags().StringVar(&opts.InputEnv, "input-env", "", "input .env file containing secrets only")
	cmd.Flags().StringVar(&opts.Output, "output", "", "output secrets.yaml path")
	cmd.Flags().StringVar(&opts.Name, "name", "", "metadata.name; default: <service>-secret")
	cmd.Flags().StringVar(&opts.Service, "service", "", "service name, e.g. lokatra-auth")
	cmd.Flags().StringVar(&opts.Environment, "environment", "", "environment name, e.g. staging or production")
	cmd.Flags().BoolVar(&opts.Encrypt, "encrypt", false, "encrypt output with sops")
	cmd.Flags().StringVar(&opts.KeysFile, "keys-file", "", "optional allowlist of scalar secret keys, one key per line")

	_ = cmd.MarkFlagRequired("input-env")
	_ = cmd.MarkFlagRequired("output")
	_ = cmd.MarkFlagRequired("service")
	_ = cmd.MarkFlagRequired("environment")

	return cmd
}

func newSecretValidateCmd() *cobra.Command {
	opts := &SecretValidateOptions{}

	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate that secrets.yaml looks SOPS-encrypted",
		RunE: func(cmd *cobra.Command, args []string) error {
			return secretValidate(*opts)
		},
	}

	cmd.Flags().StringVar(&opts.File, "file", "", "secrets.yaml path")
	_ = cmd.MarkFlagRequired("file")

	return cmd
}

func newEnvRenderCmd() *cobra.Command {
	opts := &EnvRenderOptions{}

	cmd := &cobra.Command{
		Use:   "render",
		Short: "Render final .env and secret files from config/secrets/release manifests",
		RunE: func(cmd *cobra.Command, args []string) error {
			return envRender(*opts)
		},
	}

	cmd.Flags().StringVar(&opts.ConfigPath, "config", "", "config.yaml path")
	cmd.Flags().StringVar(&opts.SecretsPath, "secrets", "", "secrets.yaml path")
	cmd.Flags().StringVar(&opts.ReleasePath, "release", "", "release.yaml path")
	cmd.Flags().StringVar(&opts.OutputEnv, "output-env", "", "output .env path")
	cmd.Flags().StringVar(&opts.OutputSecretDir, "output-secret-dir", "", "output directory for rendered secret files")

	_ = cmd.MarkFlagRequired("config")
	_ = cmd.MarkFlagRequired("secrets")
	_ = cmd.MarkFlagRequired("release")
	_ = cmd.MarkFlagRequired("output-env")

	return cmd
}

func secretGenerate(opts SecretGenerateOptions) error {
	if opts.Name == "" {
		opts.Name = opts.Service + "-secret"
	}

	envMap, err := readDotEnv(opts.InputEnv)
	if err != nil {
		return err
	}

	files, consumedFileKeys, err := extractSecretFiles(opts.InputEnv, envMap)
	if err != nil {
		return err
	}

	scalarSecrets := make(map[string]string)

	for k, v := range envMap {
		if _, consumed := consumedFileKeys[k]; consumed {
			continue
		}

		if strings.HasSuffix(k, "_FILE") ||
			strings.HasSuffix(k, "_TARGET") ||
			strings.HasSuffix(k, "_MODE") {
			return fmt.Errorf(
				"orphan file metadata key %s found. For file secrets, use: <PREFIX>_FILE and <PREFIX>_TARGET. <PREFIX>_MODE is optional",
				k,
			)
		}

		scalarSecrets[k] = v
	}

	if opts.KeysFile != "" {
		allowedKeys, err := readLines(opts.KeysFile)
		if err != nil {
			return err
		}

		filtered := map[string]string{}

		for _, key := range allowedKeys {
			value, ok := scalarSecrets[key]
			if !ok {
				return fmt.Errorf("key %s not found in %s", key, opts.InputEnv)
			}
			filtered[key] = value
		}

		scalarSecrets = filtered
	}

	manifest := Manifest{
		APIVersion: apiVersion,
		Kind:       "Secret",
		Metadata: map[string]string{
			"name":        opts.Name,
			"service":     opts.Service,
			"environment": opts.Environment,
		},
		Data:  scalarSecrets,
		Files: files,
	}

	out, err := yaml.Marshal(manifest)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(opts.Output), 0o755); err != nil {
		return err
	}

	if err := writeFileAtomic(opts.Output, out, 0o600); err != nil {
		return err
	}

	if opts.Encrypt {
		if err := run("sops", "--encrypt", "--in-place", opts.Output); err != nil {
			return fmt.Errorf("sops encrypt failed: %w", err)
		}
	}

	fmt.Println("generated:", opts.Output)

	if len(files) > 0 {
		fmt.Println("included secret files:")
		for _, path := range sortedFileKeys(files) {
			fmt.Printf("  - %s mode=%s\n", path, files[path].Mode)
		}
	}

	return nil
}

func secretValidate(opts SecretValidateOptions) error {
	content, err := os.ReadFile(opts.File)
	if err != nil {
		return err
	}

	text := string(content)

	if !strings.Contains(text, "sops:") {
		return errors.New("missing sops metadata")
	}

	if !strings.Contains(text, "ENC[") {
		return errors.New("file does not look encrypted: missing ENC[...]")
	}

	fmt.Println("valid encrypted secret:", opts.File)
	return nil
}

func envRender(opts EnvRenderOptions) error {
	config, err := readManifestPlain(opts.ConfigPath)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}

	secrets, err := readManifestMaybeSOPS(opts.SecretsPath)
	if err != nil {
		return fmt.Errorf("read secrets: %w", err)
	}

	release, err := readManifestPlain(opts.ReleasePath)
	if err != nil {
		return fmt.Errorf("read release: %w", err)
	}

	if release.Spec.Image == "" {
		return errors.New("release spec.image is required")
	}

	if release.Spec.Tag == "" {
		return errors.New("release spec.tag is required")
	}

	merged := map[string]string{}

	for k, v := range config.Data {
		merged[k] = v
	}

	for k, v := range secrets.Data {
		merged[k] = v
	}

	merged["LOCON_IMAGE"] = release.Spec.Image + ":" + release.Spec.Tag

	if merged["APP_REVISION"] == "__LOCON_RELEASE_TAG__" || merged["APP_REVISION"] == "" {
		merged["APP_REVISION"] = release.Spec.Tag
	}

	envBytes := renderDotEnv(merged)

	if err := os.MkdirAll(filepath.Dir(opts.OutputEnv), 0o755); err != nil {
		return err
	}

	if err := writeFileAtomic(opts.OutputEnv, envBytes, 0o600); err != nil {
		return err
	}

	if opts.OutputSecretDir != "" {
		if err := renderSecretFiles(opts.OutputSecretDir, secrets.Files); err != nil {
			return err
		}
	}

	fmt.Println("rendered env:", opts.OutputEnv)

	if opts.OutputSecretDir != "" {
		fmt.Println("rendered secret dir:", opts.OutputSecretDir)
	}

	return nil
}

func extractSecretFiles(inputEnvPath string, envMap map[string]string) (map[string]SecretFile, map[string]struct{}, error) {
	files := map[string]SecretFile{}
	consumedKeys := map[string]struct{}{}
	missingChecklist := []string{}

	for key, rawPath := range envMap {
		if !strings.HasSuffix(key, "_FILE") {
			continue
		}

		prefix := strings.TrimSuffix(key, "_FILE")
		targetKey := prefix + "_TARGET"
		modeKey := prefix + "_MODE"

		sourcePath := strings.TrimSpace(rawPath)
		if sourcePath == "" {
			return nil, nil, fmt.Errorf("%s is empty", key)
		}

		targetPath := strings.TrimSpace(envMap[targetKey])
		if targetPath == "" {
			missingChecklist = append(missingChecklist,
				fmt.Sprintf(
					"- %s exists, but %s is missing. Add:\n  %s=<relative/path/inside/secrets-dir>",
					key,
					targetKey,
					targetKey,
				),
			)
			continue
		}

		cleanTargetPath, err := cleanRelativePath(targetPath)
		if err != nil {
			return nil, nil, fmt.Errorf("%s has invalid target path %q: %w", targetKey, targetPath, err)
		}

		resolvedPath, err := resolvePathRelativeToInput(inputEnvPath, sourcePath)
		if err != nil {
			return nil, nil, fmt.Errorf("%s=%s: %w", key, sourcePath, err)
		}

		content, err := os.ReadFile(resolvedPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read %s from %s: %w", key, resolvedPath, err)
		}

		mode := autoSecretFileMode(key, cleanTargetPath)

		// Optional override. Not required.
		if rawMode := strings.TrimSpace(envMap[modeKey]); rawMode != "" {
			mode = rawMode
		}

		if _, err := parseFileMode(mode, 0o400); err != nil {
			return nil, nil, fmt.Errorf("%s has invalid mode %q: %w", modeKey, mode, err)
		}

		files[cleanTargetPath] = SecretFile{
			Mode:  mode,
			Value: string(content),
		}

		consumedKeys[key] = struct{}{}
		consumedKeys[targetKey] = struct{}{}
		consumedKeys[modeKey] = struct{}{}
	}

	if len(missingChecklist) > 0 {
		return nil, nil, fmt.Errorf(
			"missing secret file target mapping:\n%s",
			strings.Join(missingChecklist, "\n"),
		)
	}

	return files, consumedKeys, nil
}

func autoSecretFileMode(envKey string, targetPath string) string {
	key := strings.ToLower(envKey)
	path := strings.ToLower(targetPath)

	publicHints := []string{
		"public",
		"jwks",
		".pub",
		".crt",
		".cer",
		"ca.pem",
		"certificate",
	}

	for _, hint := range publicHints {
		if strings.Contains(key, hint) || strings.Contains(path, hint) {
			return "0444"
		}
	}

	return "0400"
}

func renderSecretFiles(outputDir string, files map[string]SecretFile) error {
	if len(files) == 0 {
		return nil
	}

	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return err
	}

	for targetPath, file := range files {
		cleanTarget, err := cleanRelativePath(targetPath)
		if err != nil {
			return fmt.Errorf("invalid secret file path %s: %w", targetPath, err)
		}

		fullPath := filepath.Join(outputDir, cleanTarget)

		if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
			return err
		}

		mode, err := parseFileMode(file.Mode, 0o400)
		if err != nil {
			return fmt.Errorf("invalid mode for %s: %w", targetPath, err)
		}

		if err := writeFileAtomic(fullPath, []byte(file.Value), mode); err != nil {
			return err
		}

		if err := os.Chmod(fullPath, mode); err != nil {
			return err
		}
	}

	return nil
}

func cleanRelativePath(p string) (string, error) {
	if filepath.IsAbs(p) {
		return "", errors.New("absolute path is not allowed")
	}

	cleaned := filepath.Clean(p)

	if cleaned == "." || cleaned == "" {
		return "", errors.New("empty path")
	}

	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
		return "", errors.New("path traversal is not allowed")
	}

	return filepath.ToSlash(cleaned), nil
}

func parseFileMode(raw string, fallback os.FileMode) (os.FileMode, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}

	parsed, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		return 0, err
	}

	return os.FileMode(parsed), nil
}

func readManifestPlain(path string) (Manifest, error) {
	var m Manifest

	content, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}

	if err := yaml.Unmarshal(content, &m); err != nil {
		return m, err
	}

	return m, nil
}

func readManifestMaybeSOPS(path string) (Manifest, error) {
	var m Manifest

	content, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}

	if strings.Contains(string(content), "sops:") {
		decrypted, err := runOutput("sops", "--decrypt", path)
		if err != nil {
			return m, fmt.Errorf("sops decrypt failed: %w", err)
		}

		if err := yaml.Unmarshal(decrypted, &m); err != nil {
			return m, err
		}

		return m, nil
	}

	if err := yaml.Unmarshal(content, &m); err != nil {
		return m, err
	}

	return m, nil
}

func readDotEnv(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	result := map[string]string{}
	scanner := bufio.NewScanner(file)
	lineNumber := 0

	for scanner.Scan() {
		lineNumber++

		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		line = strings.TrimPrefix(line, "export ")

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid .env line %d: %s", lineNumber, line)
		}

		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		if key == "" {
			return nil, fmt.Errorf("empty key in .env line %d", lineNumber)
		}

		value = unquoteEnvValue(value)
		value = strings.ReplaceAll(value, `\n`, "\n")

		result[key] = value
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}

	return result, nil
}

func unquoteEnvValue(value string) string {
	if len(value) < 2 {
		return value
	}

	if strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		unquoted, err := strconv.Unquote(value)
		if err == nil {
			return unquoted
		}
		return strings.TrimSuffix(strings.TrimPrefix(value, `"`), `"`)
	}

	if strings.HasPrefix(value, `'`) && strings.HasSuffix(value, `'`) {
		return strings.TrimSuffix(strings.TrimPrefix(value, `'`), `'`)
	}

	return value
}

func renderDotEnv(data map[string]string) []byte {
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}

	sort.Strings(keys)

	var b bytes.Buffer

	for _, key := range keys {
		value := data[key]
		value = strings.ReplaceAll(value, "\n", `\n`)

		b.WriteString(key)
		b.WriteString("=")
		b.WriteString(formatEnvValue(value))
		b.WriteString("\n")
	}

	return b.Bytes()
}

func formatEnvValue(value string) string {
	if value == "" {
		return `""`
	}

	if strings.ContainsAny(value, " \t#\"'`$\\") {
		return strconv.Quote(value)
	}

	return value
}

func readLines(path string) ([]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	lines := []string{}

	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		lines = append(lines, line)
	}

	return lines, nil
}

func resolvePathRelativeToInput(inputEnvPath string, sourcePath string) (string, error) {
	if filepath.IsAbs(sourcePath) {
		if _, err := os.Stat(sourcePath); err != nil {
			return "", err
		}
		return sourcePath, nil
	}

	if _, err := os.Stat(sourcePath); err == nil {
		return sourcePath, nil
	}

	baseDir := filepath.Dir(inputEnvPath)
	candidate := filepath.Join(baseDir, sourcePath)

	if _, err := os.Stat(candidate); err == nil {
		return candidate, nil
	}

	return "", fmt.Errorf("file not found at %s or %s", sourcePath, candidate)
}

func sortedFileKeys(files map[string]SecretFile) []string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	tmp := path + ".tmp"

	if err := os.WriteFile(tmp, content, mode); err != nil {
		return err
	}

	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	return nil
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runOutput(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Stderr = os.Stderr
	return cmd.Output()
}

func exitErr(message string) {
	fmt.Fprintln(os.Stderr, "error:", message)
	os.Exit(1)
}
