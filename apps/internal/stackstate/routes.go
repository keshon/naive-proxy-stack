package stackstate

import (
	"iter"
	"strings"
)

// RouteRows yields the fields of each nonblank routes.conf record. Comment
// records can contain route metadata and are kept for consumers that need it.
func RouteRows(config string) iter.Seq[[]string] {
	return func(yield func([]string) bool) {
		for line := range strings.SplitSeq(config, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && !yield(fields) {
				return
			}
		}
	}
}
