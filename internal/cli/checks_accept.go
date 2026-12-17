package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/strictjson"
)

func runChecksAccept(ctx context.Context, target *agentclient.Target, asJSON bool, out, errout io.Writer) int {
	body, _ := json.Marshal(api.AcceptPublicPortsRequest{}) //nolint:errcheck // The empty request has no unsupported JSON values.
	result, err := agentclient.DoResult(ctx, newReadClient("checks", false), target.Base, target.Prefix, target.Token, "POST", "cluster/checks/public_ports/accept", "", body)
	if isInterrupt(ctx) {
		return 130
	}
	if err != nil {
		printAgentRequestError(out, errout, *target, err, asJSON)
		return 1
	}
	if result.Status == 404 {
		printRefusal(errout, "this agent does not support accepting public ports; upgrade it with kedgr setup", !asJSON)
		return 1
	}
	if result.Status != 200 {
		if result.Status >= 200 && result.Status < 300 {
			fmt.Fprintln(errout, "invalid agent response")
		} else {
			printAgentRefusal(errout, terminalSafe(target.Redact(agentclient.Message(result.Status, result.Data))), !asJSON, result.Older)
		}
		return 1
	}
	return printAcceptedPublicPorts(out, errout, result.Data, asJSON)
}

func printAcceptedPublicPorts(out, errout io.Writer, body []byte, asJSON bool) int {
	var result api.AcceptedPublicPorts
	if !utf8.Valid(body) || strictjson.Unmarshal(body, &result) != nil || !printableAcceptedPortText(result.Server) || result.Accepted == nil {
		fmt.Fprintln(errout, "invalid agent response")
		return 1
	}
	for _, line := range result.Accepted {
		if !printableAcceptedPortText(line) {
			fmt.Fprintln(errout, "invalid agent response")
			return 1
		}
	}
	if asJSON {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(result) //nolint:errcheck // The validated response is complete; a final output failure has no remaining response channel.
		return 0
	}
	if len(result.Accepted) == 0 {
		fmt.Fprintf(out, "no public ports on server %s; accepted set cleared\n", terminalSafe(result.Server))
		return 0
	}
	fmt.Fprintf(out, "accepted public ports on server %s:\n", terminalSafe(result.Server))
	for _, line := range result.Accepted {
		fmt.Fprintln(out, "  "+terminalSafe(line))
	}
	return 0
}

func printableAcceptedPortText(text string) bool {
	return strings.TrimSpace(text) != "" && strings.IndexFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
