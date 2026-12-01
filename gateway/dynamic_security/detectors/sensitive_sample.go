package detectors

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/jiuzhang-waf/gateway/dynamic_security/parser"
	"github.com/jiuzhang-waf/gateway/dynamic_security/sampleseal"
)

// 字段名命中但未取到非空标量值时的受控值形态特征枚举（与服务端 sweep 白名单对齐）。
const (
	SensitiveValueShapeEmpty    = "empty"
	SensitiveValueShapeNull     = "null"
	SensitiveValueShapeObject   = "object"
	SensitiveValueShapeArray    = "array"
	SensitiveValueShapeRedacted = "redacted"
)

const maxResponseJSONLookupSteps = 256

// attachSensitiveSample 为字段名命中附加脱敏样本与可选密文样本；无非空标量值时附加 value_shape。
// 原始明文仅在内存中参与脱敏与密封，绝不落入 Evidence；密封失败静默跳过 sealed_sample，绝不降级写明文。
func attachSensitiveSample(evidence map[string]string, dataType, direction, location, field, raw, fallbackShape string, sealer *sampleseal.Sealer) {
	if evidence == nil {
		return
	}
	if location == "header" && raw == "[redacted]" {
		evidence["value_shape"] = SensitiveValueShapeRedacted
		return
	}
	if masked := MaskSensitiveSample(dataType, raw); masked != "" {
		evidence["masked_sample"] = masked
		if sealer != nil {
			path := sampleseal.CanonicalStructuredPath(location, field)
			if sealed, err := sealer.Seal(raw, direction, path); err == nil && sealed != "" {
				evidence["sealed_sample"] = sealed
			}
		}
		return
	}
	evidence["value_shape"] = normalizeSensitiveValueShape(fallbackShape)
}

// attachValueLevelSealedSample 为值级命中附加可选密文样本。
// sealer == nil 时不新增任何键，保证既有 6 键证据契约零变化；出错时跳过，绝不落明文。
func attachValueLevelSealedSample(evidence map[string]string, direction, location, field, matchedValue string, sealer *sampleseal.Sealer) {
	if evidence == nil || sealer == nil || sanitizeSensitiveSampleInput(matchedValue) == "" {
		return
	}
	path := sampleseal.CanonicalStructuredPath(location, field)
	if sealed, err := sealer.Seal(matchedValue, direction, path); err == nil && sealed != "" {
		evidence["sealed_sample"] = sealed
	}
}

func normalizeSensitiveValueShape(shape string) string {
	switch shape {
	case SensitiveValueShapeEmpty, SensitiveValueShapeNull, SensitiveValueShapeObject, SensitiveValueShapeArray, SensitiveValueShapeRedacted:
		return shape
	default:
		return SensitiveValueShapeEmpty
	}
}

func shapeFromFieldType(fieldType string) string {
	switch fieldType {
	case "null":
		return SensitiveValueShapeNull
	case "object":
		return SensitiveValueShapeObject
	case "array":
		return SensitiveValueShapeArray
	default:
		return SensitiveValueShapeEmpty
	}
}

// extractRequestFieldSample 按位置从 parser.Parsed 提取字段名命中对应的标量值或无值形态。
func extractRequestFieldSample(p *parser.Parsed, location, fieldPath, fieldType string) (string, string) {
	if p == nil {
		return "", shapeFromFieldType(fieldType)
	}
	switch location {
	case "json":
		return extractRequestJSONFieldSample(p, fieldPath, fieldType)
	case "form":
		if v, ok := p.FormValues[fieldPath]; ok && sanitizeSensitiveSampleInput(v) != "" {
			return v, ""
		}
		return "", SensitiveValueShapeEmpty
	case "xml":
		if v, ok := p.XMLValues[fieldPath]; ok && sanitizeSensitiveSampleInput(v) != "" {
			return v, ""
		}
		return "", SensitiveValueShapeEmpty
	default:
		return "", shapeFromFieldType(fieldType)
	}
}

// extractRequestJSONFieldSample 从 JSONValues 提取标量值；数组路径（含 "[]"）首元素为空/null 时
// 按确定性键序回退查找后续元素（如 items[1].password），仍无值则按字段类型归入 value_shape。
func extractRequestJSONFieldSample(p *parser.Parsed, fieldPath, fieldType string) (string, string) {
	if v, ok := p.JSONValues[fieldPath]; ok && sanitizeSensitiveSampleInput(v) != "" {
		return v, ""
	}
	if strings.Contains(fieldPath, "[]") && len(p.JSONValues) > 0 {
		for _, k := range sortedKeys(p.JSONValues) {
			if k == fieldPath {
				continue
			}
			if normalizeIndexedJSONPath(k) == fieldPath {
				if v := p.JSONValues[k]; sanitizeSensitiveSampleInput(v) != "" {
					return v, ""
				}
			}
		}
	}
	return "", shapeFromFieldType(fieldType)
}

// normalizeIndexedJSONPath 将数组下标段（如 items[1].pwd）归一化为 items[].pwd，零正则分配。
func normalizeIndexedJSONPath(path string) string {
	if !strings.ContainsRune(path, '[') {
		return path
	}
	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); {
		if path[i] == '[' {
			j := i + 1
			for j < len(path) && path[j] >= '0' && path[j] <= '9' {
				j++
			}
			if j > i+1 && j < len(path) && path[j] == ']' {
				b.WriteString("[]")
				i = j + 1
				continue
			}
		}
		b.WriteByte(path[i])
		i++
	}
	return b.String()
}

// AttachResponseFieldSample 为响应侧 JSON 字段名命中（sensitive.response_field）从内存解码树 jsonRoot
// 提取首个非空标量值，写入 masked_sample（及可选 sealed_sample）或无值形态 value_shape。
func AttachResponseFieldSample(evidence map[string]string, jsonRoot any, fieldPath, fieldType, dataType string, sealer *sampleseal.Sealer) {
	raw, shape := lookupResponseJSONScalar(jsonRoot, fieldPath, fieldType)
	attachSensitiveSample(evidence, dataType, "RESPONSE", responseSensitiveValueLocation, fieldPath, raw, shape, sealer)
}

type responseJSONPathStep struct {
	isArray bool
	key     string
}

func parseResponseJSONPath(fieldPath string) []responseJSONPathStep {
	if fieldPath == "" {
		return nil
	}
	parts := strings.Split(fieldPath, ".")
	steps := make([]responseJSONPathStep, 0, len(parts)+2)
	for _, seg := range parts {
		arrCount := 0
		for strings.HasSuffix(seg, "[]") {
			seg = strings.TrimSuffix(seg, "[]")
			arrCount++
		}
		if seg != "" {
			steps = append(steps, responseJSONPathStep{key: seg})
		}
		for i := 0; i < arrCount; i++ {
			steps = append(steps, responseJSONPathStep{isArray: true})
		}
	}
	return steps
}

// lookupResponseJSONScalar 按点路径与 [] 数组通配在已解码 JSON 树中提取首个非空标量值。
// 遍历步数受 maxResponseJSONLookupSteps 封顶，防深层/大数组 CPU 放大。
func lookupResponseJSONScalar(root any, fieldPath, fieldType string) (string, string) {
	if root == nil || fieldPath == "" {
		return "", shapeFromFieldType(fieldType)
	}
	steps := parseResponseJSONPath(fieldPath)
	if len(steps) == 0 {
		return "", shapeFromFieldType(fieldType)
	}
	budget := maxResponseJSONLookupSteps
	var sawNull, sawObject, sawArray, sawEmpty bool
	var walk func(node any, idx int) (string, bool)
	walk = func(node any, idx int) (string, bool) {
		if idx == len(steps) {
			switch t := node.(type) {
			case string:
				if sanitizeSensitiveSampleInput(t) != "" {
					return t, true
				}
				sawEmpty = true
			case json.Number:
				s := t.String()
				if sanitizeSensitiveSampleInput(s) != "" {
					return s, true
				}
				sawEmpty = true
			case float64:
				return strconv.FormatFloat(t, 'g', -1, 64), true
			case bool:
				return strconv.FormatBool(t), true
			case nil:
				sawNull = true
			case map[string]any:
				sawObject = true
			case []any:
				sawArray = true
			}
			return "", false
		}
		if budget <= 0 {
			return "", false
		}
		budget--
		step := steps[idx]
		if step.isArray {
			arr, ok := node.([]any)
			if !ok {
				return "", false
			}
			for _, item := range arr {
				if budget <= 0 {
					break
				}
				if val, found := walk(item, idx+1); found {
					return val, true
				}
			}
			return "", false
		}
		obj, ok := node.(map[string]any)
		if !ok {
			return "", false
		}
		child, exists := obj[step.key]
		if !exists {
			return "", false
		}
		return walk(child, idx+1)
	}

	if val, found := walk(root, 0); found {
		return val, ""
	}
	switch {
	case sawObject:
		return "", SensitiveValueShapeObject
	case sawArray:
		return "", SensitiveValueShapeArray
	case sawEmpty:
		return "", SensitiveValueShapeEmpty
	case sawNull:
		return "", SensitiveValueShapeNull
	default:
		return "", shapeFromFieldType(fieldType)
	}
}
