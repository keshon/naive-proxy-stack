package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

type setupRoute struct {
	ID     string   `json:"id"`
	Hops   []string `json:"hops"`
	ExitID string   `json:"exitId"`
	Host   string   `json:"host,omitempty"`
}

type stackTopology struct {
	Exit       string            `json:"exit"`
	Relay      string            `json:"relay"`
	Ingress    string            `json:"ingress"`
	Routes     []setupRoute      `json:"routes"`
	Labels     map[string]string `json:"labels,omitempty"`
	NodeLabels map[string]string `json:"nodeLabels,omitempty"`
	Enrollment *relayEnrollment  `json:"enrollment,omitempty"`
	Revision   string            `json:"-"`
}

func (p *panel) readTopology(ctx context.Context) (stackTopology, error) {
	output, err := p.ctlCommand(ctx, "topology").Output()
	if err != nil {
		return stackTopology{}, err
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	fields := strings.Split(lines[0], "\t")
	if len(fields) != 3 {
		return stackTopology{}, errors.New("unexpected stack configuration")
	}

	routes := make([]setupRoute, 0, len(lines)-1)
	labels := make(map[string]string)
	nodeLabels := make(map[string]string)
	relayExits := make(map[string][2]string)
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, "@relay-exit\t") {
			record := strings.Split(line, "\t")
			if len(record) != 4 {
				return stackTopology{}, errors.New("unexpected relay exit")
			}
			relayExits[record[1]] = [2]string{record[2], record[3]}
			continue
		}
		if strings.HasPrefix(line, "@exit-route\t") {
			record := strings.Split(line, "\t")
			if len(record) != 4 {
				return stackTopology{}, errors.New("unexpected exit route")
			}
			routes = append(routes, setupRoute{ID: record[1], Hops: []string{}, ExitID: record[2], Host: record[3]})
			continue
		}
		if strings.HasPrefix(line, "@node-label\t") {
			record := strings.SplitN(line, "\t", 3)
			if len(record) != 3 {
				return stackTopology{}, errors.New("unexpected node label")
			}
			nodeLabels[record[1]] = record[2]
			continue
		}
		if strings.HasPrefix(line, "@label\t") {
			record := strings.SplitN(line, "\t", 3)
			if len(record) != 3 {
				return stackTopology{}, errors.New("unexpected route label")
			}
			labels[record[1]] = record[2]
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			return stackTopology{}, errors.New("unexpected route configuration")
		}
		routes = append(routes, setupRoute{ID: parts[0], Hops: parts[1:], ExitID: "local"})
	}
	for i := range routes {
		if target, ok := relayExits[routes[i].ID]; ok {
			routes[i].ExitID, routes[i].Host = target[0], target[1]
		}
	}

	return stackTopology{
		Exit: fields[0], Relay: fields[1], Ingress: fields[2],
		Routes: routes, Labels: labels, NodeLabels: nodeLabels, Enrollment: p.enrollment,
		Revision: fmt.Sprintf("%x", sha256.Sum256(output)),
	}, nil
}
