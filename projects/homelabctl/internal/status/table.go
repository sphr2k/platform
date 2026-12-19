package status

import "strings"

type tableCol struct {
	header string
	value  string
	from   string
	to     string
}

type view struct {
	cols   []tableCol
	chunks [][]tableCol
	notes  []string
}

func col(header, value string) tableCol {
	return tableCol{header: header, value: strings.TrimSpace(value)}
}

func (v view) withNote(note string) view {
	note = strings.TrimSpace(note)
	if note != "" {
		v.notes = append(v.notes, note)
	}
	return v
}

func noteView(notes ...string) view {
	return view{notes: nonEmpty(notes)}
}

func (v view) allCols() []tableCol {
	if len(v.chunks) == 0 {
		return visibleCols(v.cols)
	}
	var out []tableCol
	for _, chunk := range v.chunks {
		out = append(out, visibleCols(chunk)...)
	}
	return out
}

func visibleCols(cols []tableCol) []tableCol {
	out := make([]tableCol, 0, len(cols))
	for _, c := range cols {
		if c.header != "" && c.value != "" {
			out = append(out, c)
		}
	}
	return out
}
