// Command insert-fib-rule prepends a local-destination return rule to the
// existing IPv4 aws-cni nat-prerouting chain in the current network namespace.
package main

import (
	"fmt"
	"log"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func main() {
	conn, err := nftables.New()
	if err != nil {
		log.Fatalf("open nftables connection: %v", err)
	}
	if err := insertFibRule(conn); err != nil {
		log.Fatalf("insert rule into ip aws-cni nat-prerouting: %v", err)
	}
	fmt.Println("Inserted fib daddr type local return at the start of ip aws-cni nat-prerouting")
}

func insertFibRule(conn *nftables.Conn) error {
	table := &nftables.Table{Family: nftables.TableFamilyIPv4, Name: "aws-cni"}
	chain := &nftables.Chain{Table: table, Name: "nat-prerouting"}

	conn.InsertRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			// Look up the destination's route type in register 1.
			&expr.Fib{Register: 1, FlagDADDR: true, ResultADDRTYPE: true},
			&expr.Cmp{
				Op:       expr.CmpOpEq,
				Register: 1,
				Data:     binaryutil.NativeEndian.PutUint32(unix.RTN_LOCAL),
			},
			&expr.Verdict{Kind: expr.VerdictReturn},
		},
	})
	return conn.Flush()
}
