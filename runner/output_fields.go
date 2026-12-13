package runner

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// fieldExclusions maps the names given to -eof onto the keys and columns the
// output writers emit. A field can be named by its Go name, its json key, its
// csv column or its markdown column, so the name a user sees in one format
// works in the others too.
type fieldExclusions struct {
	jsonKeys  map[string]bool
	nested    map[string]map[string]bool // json key -> the keys to drop inside it
	columns   map[string]bool
	wanted    map[string]bool
	mdColumns map[int]bool
}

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

	exclusions := &fieldExclusions{jsonKeys: map[string]bool{}, nested: map[string]map[string]bool{}, columns: map[string]bool{}, wanted: wanted, mdColumns: map[int]bool{}}
	resultType := reflect.TypeOf(Result{})
	for i := 0; i < resultType.NumField(); i++ {
		field := resultType.Field(i)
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
			}
		}
	}

	// A name can also match nothing but the flattened column it prints as, so
	// the exclusions stay even when no field name or tag matched.

	// The markdown indexes come from the table header, so the separator line
	// and the rows lose the same cells as the header.
	headerCells := splitMarkdownCells(strings.SplitN(Result{}.MarkdownHeader(), "\n", 2)[0])
	for i, cell := range headerCells {
		if exclusions.columns[strings.TrimSpace(cell)] {
			exclusions.mdColumns[i] = true
		}
	}

	return exclusions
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

// dropJSON removes the excluded keys from a marshalled result and keeps the
// order of the keys that stay. Zeroing the struct is not enough: a field whose
// tag has no omitempty still marshals its zero value, which is why -eof did
// nothing for status_code, failed, timestamp and every other such field.
func (e *fieldExclusions) dropJSON(data []byte) ([]byte, error) {
	return dropJSONKeys(data, e.jsonKeys, e.nested)
}

// dropJSONKeys is dropJSON for one object, so a nested object can be dropped
// into the same way its parent is.
func dropJSONKeys(data []byte, drop map[string]bool, nested map[string]map[string]bool) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if _, err := decoder.Token(); err != nil {
		return nil, err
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
		if drop[key] {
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
	return strings.TrimSpace(out.String())
}

// dropMarkdownColumns removes the excluded columns from the lines of a markdown
// table. The column indexes are the ones the table header gave, so a row loses
// the same cells as the header.
func (e *fieldExclusions) dropMarkdownColumns(table string) string {
	if len(e.mdColumns) == 0 {
		return table
	}

	lines := strings.Split(table, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			continue
		}

		cells := splitMarkdownCells(line)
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
