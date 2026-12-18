package runner

import (
	"bytes"
	"encoding"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// fieldExclusions maps the names given to -eof onto the keys and columns the
// output writers emit. A field can be named by its Go name, its json key, its
// csv column or its markdown column, so the name a user sees in one format
// works in the others too.
type fieldExclusions struct {
	jsonKeys     map[string]bool
	nested       map[string]map[string]bool // json key -> the keys to drop inside it
	columns      map[string]bool
	wanted       map[string]bool
	mdColumns    map[int]bool
	mdNested     map[int]map[string]bool // markdown column -> the keys to drop in its cell
	resultFields map[int]bool
	resultNested map[int]map[string]bool // Result field index -> the keys to zero inside it
}

// errNotAnObject says a value is not a json object, so there is nothing inside
// it to drop.
var errNotAnObject = errors.New("not a json object")

// textMarshalerType marks a struct that prints as text, such as time.Time, and
// so is one column rather than an object of keys.
var textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()

func newFieldExclusions(fields []string) *fieldExclusions {
	if len(fields) == 0 {
		return nil
	}

	wanted := make(map[string]bool, len(fields))
	for _, field := range fields {
		if field = strings.ToLower(strings.TrimSpace(field)); field != "" {
			wanted[field] = true
		}
	}
	if len(wanted) == 0 {
		return nil
	}

	exclusions := &fieldExclusions{jsonKeys: map[string]bool{}, nested: map[string]map[string]bool{}, columns: map[string]bool{}, wanted: wanted, mdColumns: map[int]bool{}, resultFields: map[int]bool{}, resultNested: map[int]map[string]bool{}}
	resultType := reflect.TypeOf(Result{})
	for i := 0; i < resultType.NumField(); i++ {
		field := resultType.Field(i)
		if !field.IsExported() {
			continue
		}
		jsonKey := tagName(field.Tag.Get("json"))
		csvColumn := tagName(field.Tag.Get("csv"))
		mdColumn := tagName(field.Tag.Get("md"))

		matched := false
		for _, name := range []string{field.Name, jsonKey, csvColumn, mdColumn} {
			if name != "" && wanted[strings.ToLower(name)] {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}

		exclusions.resultFields[i] = true
		if jsonKey != "" {
			exclusions.jsonKeys[jsonKey] = true
		}
		if csvColumn != "" {
			exclusions.columns[csvColumn] = true
		}
		if mdColumn != "" {
			exclusions.columns[mdColumn] = true
		}
	}

	// A dotted name such as wordpress.plugins drops that key of the object, not
	// the whole object. The parent is named by its json key, its csv column or
	// its Go name.
	for i := 0; i < resultType.NumField(); i++ {
		field := resultType.Field(i)
		jsonKey := tagName(field.Tag.Get("json"))
		if jsonKey == "" {
			continue
		}
		for _, parent := range []string{field.Name, jsonKey, tagName(field.Tag.Get("csv")), tagName(field.Tag.Get("md"))} {
			if parent == "" {
				continue
			}
			for name := range wanted {
				child, ok := strings.CutPrefix(name, strings.ToLower(parent)+".")
				if !ok || child == "" {
					continue
				}
				if exclusions.nested[jsonKey] == nil {
					exclusions.nested[jsonKey] = map[string]bool{}
				}
				exclusions.nested[jsonKey][child] = true
				if childKey := nestedJSONKey(field.Type, child); childKey != "" {
					exclusions.nested[jsonKey][childKey] = true
				}
				if exclusions.resultNested[i] == nil {
					exclusions.resultNested[i] = map[string]bool{}
				}
				exclusions.resultNested[i][child] = true
			}
		}
	}

	// A name can also match nothing but the flattened column it prints as, so
	// the exclusions stay even when no field name or tag matched.

	// The markdown indexes come from the table header, so the separator line
	// and the rows lose the same cells as the header.
	headerCells := splitMarkdownCells(strings.SplitN(Result{}.MarkdownHeader(), "\n", 2)[0])
	for i, cell := range headerCells {
		name := strings.TrimSpace(cell)
		if exclusions.columns[name] {
			exclusions.mdColumns[i] = true
		}
		if len(exclusions.nested) == 0 {
			continue
		}
		// A column that prints a whole object gets the nested exclusions in its
		// cell, the way the json output does. A column that prints a scalar does
		// not: a title whose text happens to look like json is still a string.
		for j := 0; j < resultType.NumField(); j++ {
			field := resultType.Field(j)
			if tagName(field.Tag.Get("md")) != name {
				continue
			}
			fieldType := field.Type
			if fieldType.Kind() == reflect.Pointer {
				fieldType = fieldType.Elem()
			}
			if fieldType.Kind() != reflect.Struct || reflect.PointerTo(fieldType).Implements(textMarshalerType) {
				continue
			}
			if nested := exclusions.nested[tagName(field.Tag.Get("json"))]; len(nested) > 0 {
				if exclusions.mdNested == nil {
					exclusions.mdNested = map[int]map[string]bool{}
				}
				exclusions.mdNested[i] = nested
			}
		}
	}

	return exclusions
}

// filterResult returns a copy of result with the named fields zeroed, so
// OnResult and the database or dashboard see the same removals as the printed
// formats. Nested names zero only the named key of an object, and a name
// whose parent is not an object leaves its value alone.
func (e *fieldExclusions) filterResult(result Result) Result {
	if e == nil {
		return result
	}
	out := result
	outValue := reflect.ValueOf(&out).Elem()
	for i := 0; i < outValue.NumField(); i++ {
		if e.resultFields[i] {
			outValue.Field(i).SetZero()
			continue
		}
		if nested := e.resultNested[i]; len(nested) > 0 {
			outValue.Field(i).Set(filterNestedValue(outValue.Field(i), nested))
		}
	}
	return out
}

// filterNestedValue zeroes the named keys of a struct or map value without
// mutating the value the caller still holds.
func filterNestedValue(value reflect.Value, nested map[string]bool) reflect.Value {
	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() || value.Elem().Kind() != reflect.Struct {
			return value
		}
		clone := reflect.New(value.Elem().Type())
		clone.Elem().Set(value.Elem())
		filterNestedStruct(clone.Elem(), nested)
		return clone
	case reflect.Struct:
		clone := reflect.New(value.Type()).Elem()
		clone.Set(value)
		filterNestedStruct(clone, nested)
		return clone
	case reflect.Map:
		if value.IsNil() || value.Type().Key().Kind() != reflect.String {
			return value
		}
		clone := reflect.MakeMapWithSize(value.Type(), value.Len())
		iter := value.MapRange()
		for iter.Next() {
			key := iter.Key()
			if nested[strings.ToLower(key.String())] {
				continue
			}
			clone.SetMapIndex(key, iter.Value())
		}
		return clone
	default:
		return value
	}
}

// filterNestedStruct zeroes the fields of a struct (including promoted fields
// of embedded structs) whose Go name or tag matches one of the nested keys.
func filterNestedStruct(value reflect.Value, nested map[string]bool) {
	structType := value.Type()
	for i := 0; i < value.NumField(); i++ {
		field := structType.Field(i)
		fieldVal := value.Field(i)
		if field.IsExported() {
			matched := false
			for _, name := range []string{field.Name, tagName(field.Tag.Get("json")), tagName(field.Tag.Get("csv")), tagName(field.Tag.Get("md"))} {
				if name != "" && nested[strings.ToLower(name)] {
					matched = true
					break
				}
			}
			if matched {
				fieldVal.SetZero()
				continue
			}
		}
		if !field.Anonymous {
			continue
		}
		switch fieldVal.Kind() {
		case reflect.Struct:
			filterNestedStruct(fieldVal, nested)
		case reflect.Pointer:
			if !fieldVal.IsNil() && fieldVal.Elem().Kind() == reflect.Struct && fieldVal.CanSet() {
				clone := reflect.New(fieldVal.Elem().Type())
				clone.Elem().Set(fieldVal.Elem())
				filterNestedStruct(clone.Elem(), nested)
				fieldVal.Set(clone)
			}
		}
	}
}

// tagName is the name a struct tag prints the field under, or "" for a field
// the format leaves out.
func tagName(tag string) string {
	name := strings.Split(tag, ",")[0]
	if name == "-" {
		return ""
	}
	return name
}

// nestedJSONKey resolves a dotted child naming a field of a struct (including
// promoted fields of embedded structs) by its Go name or format tags to the
// json key that field prints under.
func nestedJSONKey(fieldType reflect.Type, child string) string {
	return nestedJSONKeyVisited(fieldType, child, nil)
}

func nestedJSONKeyVisited(fieldType reflect.Type, child string, visited map[reflect.Type]bool) string {
	for fieldType.Kind() == reflect.Pointer {
		fieldType = fieldType.Elem()
	}
	if fieldType.Kind() != reflect.Struct || visited[fieldType] {
		return ""
	}
	for i := 0; i < fieldType.NumField(); i++ {
		field := fieldType.Field(i)
		if !field.IsExported() {
			continue
		}
		for _, name := range []string{field.Name, tagName(field.Tag.Get("json")), tagName(field.Tag.Get("csv")), tagName(field.Tag.Get("md"))} {
			if name == "" || strings.ToLower(name) != child {
				continue
			}
			if jsonKey := tagName(field.Tag.Get("json")); jsonKey != "" {
				return jsonKey
			}
			return field.Name
		}
	}
	for i := 0; i < fieldType.NumField(); i++ {
		field := fieldType.Field(i)
		if !field.Anonymous || strings.Split(field.Tag.Get("json"), ",")[0] != "" {
			continue
		}
		if visited == nil {
			visited = map[reflect.Type]bool{fieldType: true}
		} else {
			visited[fieldType] = true
		}
		if key := nestedJSONKeyVisited(field.Type, child, visited); key != "" {
			return key
		}
	}
	return ""
}

// dropJSON removes the excluded keys from a marshalled result and keeps the
// order of the keys that stay. A value that cannot be rewritten is returned
// unchanged.
func (e *fieldExclusions) dropJSON(data []byte) []byte {
	trimmed, err := dropJSONKeys(data, e.jsonKeys, e.nested)
	if err != nil {
		return data
	}
	return trimmed
}

// dropJSONKeys is dropJSON for one object, so a nested object can be dropped
// into the same way its parent is. Anything that is not a json object is left
// alone: -eof title.foo on a title that is a string must not empty the title.
func dropJSONKeys(data []byte, drop map[string]bool, nested map[string]map[string]bool) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, errNotAnObject
	}

	var out bytes.Buffer
	out.WriteByte('{')
	first := true
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, fmt.Errorf("unexpected json token %v", token)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		if drop[key] || drop[strings.ToLower(key)] {
			continue
		}

		if inner := nested[key]; len(inner) > 0 {
			if trimmed, err := dropJSONKeys(value, inner, nil); err == nil {
				value = trimmed
			}
		}

		if !first {
			out.WriteByte(',')
		}
		first = false
		encodedKey, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		out.Write(encodedKey)
		out.WriteByte(':')
		out.Write(value)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

// dropCSVHeader is the header without the excluded columns, plus the indexes a
// row has to drop to match it. gocsv flattens a nested struct into dotted
// columns (a WordPressInfo under csv:"wordpress" prints wordpress.Plugins and
// wordpress.Themes), so a name also takes the columns below it.
func (e *fieldExclusions) dropCSVHeader(header string) (string, []int) {
	columns := strings.Split(header, ",")
	kept := make([]string, 0, len(columns))
	dropped := make([]int, 0, len(columns))
	for i, column := range columns {
		if e.columnExcluded(column) {
			dropped = append(dropped, i)
			continue
		}
		kept = append(kept, column)
	}
	return strings.Join(kept, ","), dropped
}

func (e *fieldExclusions) columnExcluded(column string) bool {
	if e.columns[column] {
		return true
	}

	lowered := strings.ToLower(column)
	if e.wanted[lowered] {
		return true
	}
	for name := range e.wanted {
		if strings.HasPrefix(lowered, name+".") {
			return true
		}
	}
	return false
}

// dropCSVCells removes the given cells from one csv row and quotes what is
// left the way the row was quoted.
func dropCSVCells(row string, dropped []int) string {
	if len(dropped) == 0 {
		return row
	}
	records, err := csv.NewReader(strings.NewReader(row)).ReadAll()
	if err != nil || len(records) == 0 {
		return row
	}

	drop := make(map[int]bool, len(dropped))
	for _, index := range dropped {
		drop[index] = true
	}

	var out bytes.Buffer
	writer := csv.NewWriter(&out)
	for _, record := range records {
		kept := make([]string, 0, len(record))
		for i, cell := range record {
			if drop[i] {
				continue
			}
			kept = append(kept, cell)
		}
		if err := writer.Write(kept); err != nil {
			return row
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return row
	}
	// The writer ends the record with a newline and quotes nothing else, so
	// drop that and nothing more: a retained cell can end in whitespace of its
	// own, and TrimSpace would eat it.
	return strings.TrimSuffix(out.String(), "\n")
}

// dropMarkdownColumns removes the excluded columns from the lines of a markdown
// table. The column indexes are the ones the table header gave, so a row loses
// the same cells as the header.
func (e *fieldExclusions) dropMarkdownColumns(table string) string {
	if len(e.mdColumns) == 0 && len(e.mdNested) == 0 {
		return table
	}

	lines := strings.Split(table, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}

		cells := splitMarkdownCells(line)
		for j := range cells {
			if nested := e.mdNested[j]; len(nested) > 0 {
				cells[j] = dropNestedFromMarkdownCell(cells[j], nested)
			}
		}
		kept := make([]string, 0, len(cells))
		for j, cell := range cells {
			if e.mdColumns[j] {
				continue
			}
			kept = append(kept, cell)
		}
		lines[i] = "|" + strings.Join(kept, "|") + "|"
	}
	return strings.Join(lines, "\n")
}

// dropNestedFromMarkdownCell drops the nested keys from a cell that holds a
// marshalled object, and leaves a cell that holds anything else alone.
func dropNestedFromMarkdownCell(cell string, nested map[string]bool) string {
	trimmed := strings.TrimSpace(cell)
	dropped, err := dropJSONKeys([]byte(unescapeMarkdown(trimmed)), nested, nil)
	if err != nil {
		return cell
	}
	return strings.Replace(cell, trimmed, escapeMarkdown(string(dropped)), 1)
}

// unescapeMarkdown reverses the escapes escapeMarkdown adds to a value.
func unescapeMarkdown(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '|') {
			out.WriteByte(s[i+1])
			i++
			continue
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// splitMarkdownCells splits one table line into its cells. A cell holds an
// escaped pipe as "\|", which is not a separator.
func splitMarkdownCells(line string) []string {
	trimmed := strings.TrimSpace(line)
	trimmed = strings.TrimPrefix(trimmed, "|")
	trimmed = strings.TrimSuffix(trimmed, "|")

	cells := make([]string, 0, 8)
	var current strings.Builder
	escaped := false
	for _, r := range trimmed {
		switch {
		case escaped:
			current.WriteRune(r)
			escaped = false
		case r == '\\':
			current.WriteRune(r)
			escaped = true
		case r == '|':
			cells = append(cells, current.String())
			current.Reset()
		default:
			current.WriteRune(r)
		}
	}
	return append(cells, current.String())
}
