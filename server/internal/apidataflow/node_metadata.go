package apidataflow

import (
	"context"
	"fmt"
	"sort"

	"github.com/jiuzhang-waf/server/internal/apm"
)

type serviceNodeMetadata struct {
	environment string
	namespace   string
	cluster     string
	addresses   []string
}

func (s *CHReader) addNodeMetadata(ctx context.Context, querier apm.CHQuerier, filter GraphFilter, graph *Graph) (*DataQuality, error) {
	serviceSet := map[string]struct{}{}
	for i := range graph.Nodes {
		if graph.Nodes[i].Type == "SERVICE" && graph.Nodes[i].Name != "" {
			serviceSet[graph.Nodes[i].Name] = struct{}{}
		}
	}
	metadata := map[string]serviceNodeMetadata{}
	if len(serviceSet) > 0 {
		serviceNames := make([]string, 0, len(serviceSet))
		for name := range serviceSet {
			serviceNames = append(serviceNames, name)
		}
		sort.Strings(serviceNames)
		where, args := graphWhere(filter, true)
		args = append(args, serviceNames)
		dq, err := s.execCHQuery(ctx, querier, func() error {
			metadata = map[string]serviceNodeMetadata{}
			rows, queryErr := querier.Query(withCHQuerySettings(ctx), `
SELECT service_name,
 argMax(environment,received_at),
 argMax(namespace,received_at),
 argMax(cluster,received_at),
 groupUniqArrayIf(10)(host,host != '')
FROM wdsp.api_observations
WHERE `+where+` AND direction = 'SERVER' AND wdsp.api_observations.service_name IN (?)
GROUP BY service_name`, args...)
			if queryErr != nil {
				return chQueryAttemptError{err: fmt.Errorf("query dataflow node metadata: %w", queryErr)}
			}
			defer rows.Close()
			for rows.Next() {
				var name string
				var item serviceNodeMetadata
				if scanErr := rows.Scan(&name, &item.environment, &item.namespace, &item.cluster, &item.addresses); scanErr != nil {
					return chQueryAttemptError{err: scanErr}
				}
				metadata[name] = item
			}
			if rowsErr := rows.Err(); rowsErr != nil {
				return chQueryAttemptError{err: rowsErr}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if dq != nil {
			return dq, nil
		}
	}
	for i := range graph.Nodes {
		node := &graph.Nodes[i]
		node.GroupName = groupNameForNode(node.Type)
		if node.Type != "SERVICE" {
			if node.Addresses == nil {
				node.Addresses = []string{}
			}
			if node.Type == "CLIENT" {
				node.Addresses = []string{node.Name}
			}
			continue
		}
		node.ServiceName = node.Name
		node.Addresses = []string{}
		item := metadata[node.Name]
		node.Environment = item.environment
		node.Namespace = item.namespace
		node.Cluster = item.cluster
		node.Addresses = append(node.Addresses, item.addresses...)
		if item.environment != "" {
			node.GroupName = item.environment
			if item.namespace != "" {
				node.GroupName += " / " + item.namespace
			}
		}
	}
	return nil, nil
}

func groupNameForNode(nodeType string) string {
	switch nodeType {
	case "KAFKA":
		return "消息与基础设施"
	case "EXTERNAL", "CLIENT":
		return "来源与外部"
	default:
		return "未分区"
	}
}

func applyNetworkView(graph *Graph) {
	ids := map[string]string{}
	names := map[string]string{}
	usedNames := map[string]bool{}
	for i := range graph.Nodes {
		node := &graph.Nodes[i]
		oldID := node.ID
		name := node.Name
		if node.Type == "SERVICE" && len(node.Addresses) > 0 {
			name = node.Addresses[0]
			if len(node.Addresses) > 1 {
				name = fmt.Sprintf("%s 等%d个地址", name, len(node.Addresses))
			}
			if usedNames[name] {
				name += " / " + node.ServiceName
			}
			node.Type = "ENDPOINT"
		} else if node.Type == "CLIENT" {
			node.Type = "ENDPOINT"
		}
		usedNames[name] = true
		node.Name = name
		node.ID = nodeID(node.Type, name)
		ids[oldID] = node.ID
		names[oldID] = name
	}
	for i := range graph.Edges {
		edge := &graph.Edges[i]
		if name := names[edge.SourceID]; name != "" {
			edge.SourceID = ids[edge.SourceID]
			edge.SourceName = name
		}
		if name := names[edge.TargetID]; name != "" {
			edge.TargetID = ids[edge.TargetID]
			edge.TargetName = name
		}
	}
	graph.View = "network"
}
