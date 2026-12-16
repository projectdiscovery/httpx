package runner

import (
	"bytes"
	"encoding"
	"encoding/csv"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"sync"
)

// csvColumn is one column of the csv output: the index chain to the struct
// field it prints and the name it prints under. gocsv built this from the
// struct tags on every row; here it is built once.
type csvColumn struct {
	index []int
	name  string
}

var (
	csvColumnsOnce sync.Once
	csvColumns     []csvColumn
)

// resultCSVColumns is the column layout of Result, in the order the csv header
// prints it, with a nested struct flattened into dotted columns.
func resultCSVColumns() []csvColumn {
	csvColumnsOnce.Do(func() {
		csvColumns = make([]csvColumn, 0, 64)
		collectCSVColumns(reflect.TypeOf(Result{}), "", nil, &csvColumns)
	})
	return csvColumns
}

func collectCSVColumns(t reflect.Type, prefix string, index []int, out *[]csvColumn) {
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() {
			continue
		}

		name := strings.Split(field.Tag.Get("csv"), ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}

		fieldType := field.Type
		if fieldType.Kind() == reflect.Pointer {
			fieldType = fieldType.Elem()
		}

		child := make([]int, len(index), len(index)+1)
		copy(child, index)
		child = append(child, i)

		// A struct prints as several dotted columns, unless it marshals itself
		// as text, which is how time.Time stays one column.
		if fieldType.Kind() == reflect.Struct && !marshalsAsText(fieldType) {
			collectCSVColumns(fieldType, prefix+name+".", child, out)
			continue
		}

		*out = append(*out, csvColumn{index: child, name: prefix + name})
	}
}

func marshalsAsText(t reflect.Type) bool {
	textMarshaler := reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
	return reflect.PointerTo(t).Implements(textMarshaler)
}

// csvField walks the index chain to the field a column prints. A nil struct
// pointer on the way has no column to print, which the caller reads as an empty
// cell.
func csvField(value reflect.Value, index []int) (reflect.Value, bool) {
	for i, x := range index {
		if i > 0 {
			for value.Kind() == reflect.Pointer {
				if value.IsNil() {
					return reflect.Value{}, false
				}
				value = value.Elem()
			}
		}
		value = value.Field(x)
	}
	return value, true
}

// csvCell is the cell gocsv wrote for a field: native kinds as themselves, a
// type that marshals itself as text as that text, and everything else as its
// json, which is where a nil slice becomes "null" and a slice becomes an array.
// A field that cannot be encoded fails the whole row, as it did before.
func csvCell(value reflect.Value) (string, error) {
	for value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface {
		if value.IsNil() {
			return "", nil
		}
		value = value.Elem()
	}
	if !value.IsValid() {
		return "", nil
	}

	if value.CanInterface() {
		if marshaler, ok := value.Interface().(encoding.TextMarshaler); ok {
			text, err := marshaler.MarshalText()
			if err != nil {
				return "", err
			}
			return string(text), nil
		}
	}

	switch value.Kind() {
	case reflect.Map:
		// gocsv has no case for a map and writes an empty cell, so a map column
		// added later keeps the same bytes here.
		return "", nil
	case reflect.Slice:
		// json.Marshal writes "null" for a nil one, and most results leave
		// most of these empty, so the common case skips the marshalling.
		if value.IsNil() {
			return "null", nil
		}
	case reflect.String:
		return value.String(), nil
	case reflect.Bool:
		if value.Bool() {
			return "true", nil
		}
		return "false", nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(value.Int(), 10), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(value.Uint(), 10), nil
	case reflect.Float32:
		return strconv.FormatFloat(value.Float(), 'f', -1, 32), nil
	case reflect.Float64:
		return strconv.FormatFloat(value.Float(), 'f', -1, 64), nil
	}

	if !value.CanInterface() {
		return "", nil
	}
	encoded, err := json.Marshal(value.Interface())
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// csvHeader is the header line of the csv output.
func csvHeader() string {
	columns := resultCSVColumns()
	names := make([]string, len(columns))
	for i, column := range columns {
		names[i] = column.name
	}

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	_ = writer.Write(names)
	writer.Flush()
	return strings.TrimSpace(buf.String())
}

// csvRow is one csv row of a result, built in one pass.
func (r Result) csvRow() string {
	columns := resultCSVColumns()
	cells := make([]string, len(columns))

	value := reflect.ValueOf(r)
	for i, column := range columns {
		if field, ok := csvField(value, column.index); ok {
			cell, err := csvCell(field)
			if err != nil {
				// gocsv failed the whole row on a field it could not encode and
				// the caller wrote nothing, so this row prints nothing.
				return ""
			}
			// The csv reader the old path used turned a CRLF inside a quoted
			// field into LF, so a preview that holds one printed that way.
			cells[i] = strings.ReplaceAll(cell, "\r\n", "\n")
		}
	}

	for i, cell := range cells {
		if len(cell) == 0 {
			continue
		}
		// NOTE(dwisiswant0): Sanitize (prevent CSV injection).
		// Spreadsheets strip leading whitespace before reading a formula.
		trimmed := strings.TrimLeft(cell, " \t\r\n\v\f")
		if len(trimmed) == 0 {
			continue
		}
		if first := trimmed[0]; (first == '=' || first == '+' || first == '-' || first == '@') && !csvPlainNumber.MatchString(trimmed) {
			cells[i] = "'" + cell
		}
	}

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	_ = writer.Write(cells)
	writer.Flush()
	return strings.TrimSpace(buf.String())
}
