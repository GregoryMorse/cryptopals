package main

import (
	"crypto/elliptic"
	"encoding/hex"
	"fmt"
)

func main() {
	vectors := []struct{ public, private, expected string }{
		{
			"04023819813ac969847059028ea88a1f30dfbcde03fc791d3a252c6b41211882ea" +
				"f93e4ae433cc12cf2a43fc0ef26400c0e125508224cdb649380f25479148a4ad",
			"2a265f8bcbdcaf94d58519141e578124cb40d64a501fba9c11847b28965bc737",
			"4d4de80f1534850d261075997e3049321a0864082d24a917863366c0724f5ae3",
		},
		{
			"04cc11887b2d66cbae8f4d306627192522932146b42f01d3c6f92bd5c8ba739b06" +
				"a2f08a029cd06b46183085bae9248b0ed15b70280c7ef13a457f5af382426031",
			"313f72ff9fe811bf573176231b286a3bdb6f1b14e05c40146590727a71c3bccd",
			"831c3f6b5f762d2f461901577af41354ac5f228c2591f84f8a6e51e2e3f17991",
		},
	}
	curve := elliptic.P256()
	for index, vector := range vectors {
		public, _ := hex.DecodeString(vector.public)
		private, _ := hex.DecodeString(vector.private)
		x, y := elliptic.Unmarshal(curve, public)
		if x == nil {
			panic("invalid public point")
		}
		sharedX, sharedY := curve.ScalarMult(x, y, private)
		fmt.Printf("case=%d expected=%s\n", index+330, vector.expected)
		fmt.Printf("case=%d x=%064x\n", index+330, sharedX)
		fmt.Printf("case=%d y=%064x\n", index+330, sharedY)
		fmt.Printf("case=%d on_curve=%t\n", index+330, curve.IsOnCurve(sharedX, sharedY))
	}
}
