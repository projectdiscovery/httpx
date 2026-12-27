package runner

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	greaterThan      = ">"
	lessThan         = "<"
	equal            = "="
	greaterThanEq    = ">="
	lessThanEq       = "<="
	notEq            = "!="
	compareOperators = []string{greaterThanEq, lessThanEq, equal, lessThan, greaterThan, notEq}
)

type FilterOperator struct {
	flag string
}

// Parse the given value into operator and value pair
func (f FilterOperator) Parse(flagValue string) (string, time.Duration, error) {
	var (
		operator string
		value    time.Duration
		err      error
	)
	flagValue = strings.TrimSpace(flagValue)
	for _, op := range compareOperators {
		if strings.HasPrefix(flagValue, op) {
			operator = op
			timeVal := strings.TrimSpace(strings.TrimPrefix(flagValue, op))
			value, err = time.ParseDuration(timeVal)
			if err != nil {
				// Only a bare number can be retried as seconds. Appending a
				// unit to a partial duration such as "1s2" would accept "1s2s".
				if _, numberErr := strconv.ParseFloat(timeVal, 64); numberErr == nil {
					value, err = time.ParseDuration(timeVal + "s")
				}
				if err != nil {
					return operator, value, fmt.Errorf("invalid value provided for %s", f.flag)
				}
			}
			break
		}
	}
	if operator == "" {
		return operator, value, fmt.Errorf("invalid operator provided for %s, valid operators are %s", f.flag, strings.Join(compareOperators, ","))
	}
	return operator, value, nil
}

// matchResponseTime reports whether actual satisfies operator and value.
func matchResponseTime(operator string, actual, value time.Duration) bool {
	switch operator {
	case greaterThanEq:
		return actual >= value
	case greaterThan:
		return actual > value
	case lessThanEq:
		return actual <= value
	case lessThan:
		return actual < value
	case equal:
		return actual == value
	case notEq:
		return actual != value
	default:
		return false
	}
}
