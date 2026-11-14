import CurveCanonicalSeaPrices
import Lean.Elab.Command
import Lean.Util.FoldConsts

/-! Inspection-only producer of the actual static price-definition graph.
It reads compiled definition expressions, never executes a challenge or
samples an input. The JSON is an inventory, not a mathematical certificate.
There are deliberately no dummy theorem declarations in this module. -/
namespace Cryptopals.CurveArithmeticPriceInventory

open Lean

def projectName (name : Name) : Bool :=
  decide (1 < (name.toString.splitOn "Cryptopals.").length)

def costName (name : Name) : Bool :=
  let last := ((name.toString.splitOn ".").getLast!).toLower
  ["price","budget","cost","charge","unit","overhead"].any
    (fun marker => decide (1 < (last.splitOn marker).length))

partial def walk (env : Environment) (todo : List Name) (seen : NameSet) (nodes : Array Json) : Array Json :=
  match todo with
  | [] => nodes
  | name::rest =>
      if seen.contains name then walk env rest seen nodes else
      let seen := seen.insert name
      match env.find? name with
      | some (.defnInfo declaration) =>
          let calls := declaration.value.getUsedConstants
          let direct := calls.filter projectName
          let external := calls.filter (fun next => !projectName next)
          let node := Json.mkObj [
            ("name",toJson name.toString),
            ("costDefinition",toJson (costName name)),
            ("directProjectCalls",toJson (direct.map Name.toString)),
            ("directExternalCalls",toJson (external.map Name.toString))]
          walk env (direct.toList++rest) seen (nodes.push node)
      | _ => walk env rest seen nodes

open Elab Command in
run_cmd do
  let roots := [
    `Cryptopals.CurveOriginalFinitePrices.classicalPrice,
    `Cryptopals.CurveOriginalSignedInputs.price,
    `Cryptopals.CurveOriginalFinitePrices.seaPrice,
    `Cryptopals.CurveCanonicalSeaPrices.price]
  let nodes := walk (← getEnv) roots {} #[]
  let result := Json.mkObj [
    ("roots",toJson (roots.map Name.toString)),
    ("definitions",toJson nodes),
    ("interpretation",toJson "Compiled definition-body inventory only; model coverage and inequalities require separate checked certificates.")]
  liftIO <| IO.FS.writeFile "../outputs/research/mathematics/arithmetic-price-inventory.json" (result.pretty++"\n")

end Cryptopals.CurveArithmeticPriceInventory
