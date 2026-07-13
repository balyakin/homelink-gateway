package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/user"
	"reflect"
	"strconv"
	"strings"

	"github.com/go-playground/validator/v10"
	"go.yaml.in/yaml/v3"
)

const maxConfigBytes = 256 * 1024

// NewValidator constructs a fully registered validator before concurrent use.
func NewValidator() *validator.Validate {
	validate := validator.New(
		validator.WithRequiredStructEnabled(),
		validator.WithTagNameFuncBlankOmit(),
	)
	validate.RegisterTagNameFunc(func(field reflect.StructField) string {
		return strings.SplitN(field.Tag.Get("yaml"), ",", 2)[0]
	})
	if err := validate.RegisterValidation("dirpath", func(field validator.FieldLevel) bool {
		value := field.Field().String()
		return value != "" && !strings.ContainsRune(value, 0)
	}); err != nil {
		return nil
	}
	return validate
}

// Load securely reads, strictly decodes and semantically validates a configuration file.
func Load(ctx context.Context, path string, validators ...*validator.Validate) (Config, error) {
	if err := context.Cause(ctx); err != nil {
		return Config{}, err
	}
	gid, err := homelinkGroupID()
	if err != nil {
		return Config{}, err
	}
	return loadOwned(ctx, path, 0, gid, validators...)
}

func loadOwned(ctx context.Context, path string, uid, gid uint32, validators ...*validator.Validate) (Config, error) {
	if err := context.Cause(ctx); err != nil {
		return Config{}, err
	}
	validate := NewValidator()
	if len(validators) > 1 {
		return Config{}, errors.New("at most one config validator is allowed")
	}
	if len(validators) == 1 {
		validate = validators[0]
	}
	if validate == nil {
		return Config{}, errors.New("config validator is required")
	}
	data, err := readOwnedFile(ctx, path, uid, gid, 0o640, 1, maxConfigBytes)
	if err != nil {
		return Config{}, fmt.Errorf("read config file: %w", err)
	}
	return Decode(ctx, data, validate)
}

func homelinkGroupID() (uint32, error) {
	group, err := user.LookupGroup("homelink")
	if err != nil {
		return 0, fmt.Errorf("lookup homelink group: %w", err)
	}
	value, err := strconv.ParseUint(group.Gid, 10, 32)
	if err != nil {
		return 0, errors.New("invalid homelink group id")
	}
	return uint32(value), nil
}

// Decode strictly decodes one complete schema-1 YAML document.
func Decode(ctx context.Context, data []byte, validate *validator.Validate) (Config, error) {
	if err := context.Cause(ctx); err != nil {
		return Config{}, err
	}
	if validate == nil {
		return Config{}, errors.New("config validator is required")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return Config{}, fmt.Errorf("decode config YAML node: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return Config{}, errors.New("config must contain one mapping document")
	}
	if err := validateYAMLNode(document.Content[0], reflect.TypeFor[Config](), ""); err != nil {
		return Config{}, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("decode typed config: %w", err)
	}
	var trailing yaml.Node
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("config must contain exactly one YAML document")
	}
	var validationErrors []error
	if err := validate.StructCtx(ctx, config); err != nil {
		validationErrors = append(validationErrors, fmt.Errorf("validate config fields: %w", err))
	}
	if err := ValidateSemantic(config); err != nil {
		validationErrors = append(validationErrors, err)
	}
	if err := errors.Join(validationErrors...); err != nil {
		return Config{}, err
	}
	return config, nil
}

func validateYAMLNode(node *yaml.Node, expected reflect.Type, path string) error {
	if node.Alias != nil || node.Kind == yaml.AliasNode {
		return fmt.Errorf("%s: YAML aliases are forbidden", path)
	}
	if node.Tag != "" && node.Tag != "!!map" && node.Tag != "!!seq" && node.Tag != "!!str" &&
		node.Tag != "!!int" && node.Tag != "!!bool" && node.Tag != "!!null" {
		return fmt.Errorf("%s: nonstandard YAML tag is forbidden", path)
	}
	if expected.Kind() == reflect.Struct {
		if node.Kind != yaml.MappingNode {
			return fmt.Errorf("%s: expected mapping", path)
		}
		fields := make(map[string]reflect.Type, expected.NumField())
		for index := 0; index < expected.NumField(); index++ {
			field := expected.Field(index)
			fields[strings.SplitN(field.Tag.Get("yaml"), ",", 2)[0]] = field.Type
		}
		seen := make(map[string]struct{}, len(fields))
		for index := 0; index < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
				return fmt.Errorf("%s: mapping keys must be plain strings", path)
			}
			if key.Value == "<<" {
				return fmt.Errorf("%s: YAML merge keys are forbidden", path)
			}
			fieldType, ok := fields[key.Value]
			if !ok {
				return fmt.Errorf("%s: unknown key %q", path, key.Value)
			}
			if _, duplicate := seen[key.Value]; duplicate {
				return fmt.Errorf("%s: duplicate key %q", path, key.Value)
			}
			seen[key.Value] = struct{}{}
			childPath := key.Value
			if path != "" {
				childPath = path + "." + key.Value
			}
			if err := validateYAMLNode(value, fieldType, childPath); err != nil {
				return err
			}
		}
		for name := range fields {
			if _, ok := seen[name]; !ok {
				return fmt.Errorf("%s: missing required key %q", path, name)
			}
		}
		return nil
	}
	if expected.Kind() == reflect.Slice {
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("%s: expected sequence", path)
		}
		for _, child := range node.Content {
			if err := validateYAMLNode(child, expected.Elem(), path+"[]"); err != nil {
				return err
			}
		}
		return nil
	}
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("%s: expected scalar", path)
	}
	return nil
}
