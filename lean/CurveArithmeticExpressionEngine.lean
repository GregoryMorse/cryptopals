import CurveArithmeticBitRelations
import CurveArithmeticLinearBridge
import CurveArithmeticRegisterModel
import Lean.Elab.Tactic
import Lean.Meta.LitValues

/-! Proof construction for the fixed arithmetic-price graph. The engine
only emits applications of checked inequalities. Unsupported expressions
fail; coefficients/degrees are closed numerals, never sampled input data.
It supplies no axioms and is not itself trusted by the proof kernel. -/
namespace Cryptopals.CurveArithmeticExpressionEngine

open Lean Meta Elab Tactic

private def pair? (e : Expr) (heads : List Name) : Option (Expr × Expr) := do
  let .const name _ := e.getAppFn | none
  if !heads.contains name then none else
    let args := e.getAppArgs
    if args.size < 2 then none else some (args[args.size-2]!, args[args.size-1]!)

private def addition? (e : Expr) := pair? e [``HAdd.hAdd, ``Add.add, ``Nat.add]
private def multiplication? (e : Expr) := pair? e [``HMul.hMul, ``Mul.mul, ``Nat.mul]
private def power? (e : Expr) := pair? e [``HPow.hPow, ``Pow.pow, ``Nat.pow]
private def subtraction? (e : Expr) := pair? e [``HSub.hSub, ``Sub.sub, ``Nat.sub]
private def division? (e : Expr) := pair? e [``HDiv.hDiv, ``Div.div, ``Nat.div]
private def remainder? (e : Expr) := pair? e [``HMod.hMod, ``Mod.mod, ``Nat.mod]
private def minimum? (e : Expr) := pair? e [``Min.min, ``Nat.min]
private def maximum? (e : Expr) := pair? e [``Max.max, ``Nat.max]
private def inequality? (e : Expr) := pair? e [``LE.le, ``Nat.le]

private def addExpr (a b : Expr) := mkApp2 (mkConst ``Nat.add) a b
private def mulExpr (a b : Expr) := mkApp2 (mkConst ``Nat.mul) a b
private def bitsExpr (a : Expr) := mkApp (mkConst ``Nat.size) a
private def signedBitsExpr (a : Expr) := bitsExpr (mkApp (mkConst ``Int.natAbs) a)

private def structuralStep? (value : Expr) : MetaM (Option Expr) := do
  if let some field ← reduceProj? value.getAppFn then
    return some ((mkAppN field value.getAppArgs).headBeta)
  reduceRecMatcher? value
private def numeralLe (a b : Nat) : MetaM Expr := do
  if a == b then return ← mkAppM ``Nat.le_refl #[mkNatLit a]
  return mkAppN (mkConst ``Nat.le_of_ble_eq_true) #[mkNatLit a,mkNatLit b,← mkEqRefl (mkConst ``Bool.true)]

private structure BoundType where
  cost : Expr
  size : Expr
  coefficient : Expr
  degree : Expr

private def boundType? (type : Expr) : MetaM (Option BoundType) := do
  let type := type.consumeMData
  if type.getAppFn.isConstOf ``CurveArithmeticPowerModel.Bounded then
    let args := type.getAppArgs
    return some ⟨args[0]!,args[1]!,args[2]!,args[3]!⟩
  let some (cost, upper) := inequality? type | return none
  if upper.getAppFn.isConstOf ``CurveArithmeticPowerModel.price then
    let args := upper.getAppArgs
    return some ⟨cost,args[0]!,args[1]!,args[2]!⟩
  let some (coefficient, powered) := multiplication? upper | return none
  let (base, degree) := (power? powered).getD (powered,mkNatLit 1)
  let some (size, one) := addition? base | return none
  unless (← getNatValue? one) == some 1 do return none
  return some ⟨cost,size,coefficient,degree⟩

private structure Rule where
  name : Name
  head : Name
  sizeIndex : Nat
  coefficient : Nat
  degree : Nat

private def closedNumeral? (value : Expr) : MetaM (Option Nat) := do
  if let some literal ← getNatValue? value then return some literal
  if value.hasFVar || value.hasMVar then return none
  getNatValue? (← whnf value)

private def rules : MetaM (Array Rule) := do
  (← getEnv).constants.foldM (init := #[]) fun found name info => do
    unless name.toString.startsWith "Cryptopals.CurveArithmetic" do return found
    let .thmInfo _ := info | return found
    unless info.levelParams.isEmpty do return found
    forallTelescopeReducing info.type fun args body => do
      let some bound ← boundType? body | return found
      let some coefficient ← closedNumeral? bound.coefficient | return found
      let some degree ← closedNumeral? bound.degree | return found
      let .const head _ := bound.cost.getAppFn | return found
      unless head.toString.startsWith "Cryptopals." do return found
      let mut index := none
      for i in [:args.size] do
        if args[i]! == bound.size then index := some i
      let some sizeIndex := index | return found
      return found.push ⟨name,head,sizeIndex,coefficient,degree⟩

private structure Growth where
  cost : Expr
  coefficient : Nat
  degree : Nat
  proof : Expr

private structure BuildState where
  cache : Std.HashMap Expr Growth := {}
  visiting : Std.HashSet Expr := {}
  steps : Nat := 0
  usedRules : Array Name := #[]
  unfolded : Array Name := #[]

private abbrev BuildM := StateT BuildState MetaM

private def normalizeLinear (proof : Expr) : MetaM Expr := do
  let type ← inferType proof
  let some (cost,upper) := inequality? type | return proof
  let some (coefficient,base) := multiplication? upper | return proof
  if (power? base).isSome then return proof
  let some (size,one) := addition? base | return proof
  unless (← getNatValue? one) == some 1 do return proof
  return ← mkAppM ``CurveArithmeticLinearBridge.of_linear #[cost,size,coefficient,proof]

private def phase (label : String) : MetaM Unit := do
  IO.FS.withFile "../outputs/research/mathematics/expression-construction-phases.log" IO.FS.Mode.append fun file =>
    file.putStrLn label

private def recursionFrame (label : String) (failure : Exception) : MetaM Unit := do
  let kind := match failure with | .error .. => "error" | .internal .. => "internal"
  IO.FS.withFile "../outputs/research/mathematics/expression-recursion-frames.log" IO.FS.Mode.append fun file =>
    file.putStrLn (label++" "++kind)

private def pack (size cost : Expr) (coefficient degree : Nat) (proof : Expr) : MetaM Growth := do
  let proof ← normalizeLinear (← instantiateMVars proof)
  let some original ← boundType? (← inferType proof) | throwError "Not a polynomial-bound proof"
  unless ← isDefEq original.size size do throwError "Conversion changed its size variable"
  let canonicalProof ← mkAppM ``CurveArithmeticExpressionRules.canonical_constants #[
    cost,size,original.coefficient,original.degree,mkNatLit coefficient,mkNatLit degree,
    ← mkEqRefl (mkNatLit coefficient), ← mkEqRefl (mkNatLit degree),proof]
  return ⟨cost,coefficient,degree,← instantiateMVars canonicalProof⟩

private def weaken (size : Expr) (bound : Growth) (coefficient degree : Nat) : MetaM Growth := do
  unless bound.coefficient ≤ coefficient && bound.degree ≤ degree do
    throwError "Requested constant/degree is too small"
  if bound.coefficient == coefficient && bound.degree == degree then return bound
  let proof ← mkAppM ``CurveArithmeticPowerModel.weaken #[bound.cost,size,
    mkNatLit bound.coefficient,mkNatLit bound.degree,mkNatLit coefficient,mkNatLit degree,bound.proof,
    ← numeralLe bound.coefficient coefficient,
    ← numeralLe bound.degree degree]
  return ⟨bound.cost,coefficient,degree,proof⟩

private def localBound? (size cost : Expr) : MetaM (Option Growth) := do
  if cost == size then
    return some ⟨cost,1,1,← mkAppM ``CurveArithmeticPowerModel.size_bound #[size]⟩
  for declaration in (← getLCtx) do
    unless declaration.isImplementationDetail do
      let type ← instantiateMVars declaration.type
      if let some (left,right) := inequality? type then
        if left == cost && right == size then
          return some ⟨cost,1,1,← mkAppM ``CurveArithmeticExpressionRules.of_le_radius #[cost,size,declaration.toExpr]⟩
      if let some bound ← boundType? type then
        if bound.cost == cost && bound.size == size then
          if let some c ← getNatValue? bound.coefficient then
            if let some d ← getNatValue? bound.degree then
              return some (← pack size cost c d declaration.toExpr)
  return none

private def upperProof (size cost upper : Expr) (bound : Growth) (proof : Expr) : MetaM Growth := do
  let result ← mkAppM ``CurveArithmeticExpressionRules.of_upper #[cost,upper,size,
    mkNatLit bound.coefficient,mkNatLit bound.degree,proof,bound.proof]
  return ⟨cost,bound.coefficient,bound.degree,result⟩

private def equalProof (size cost : Expr) (bound : Growth) (equality : Expr) : MetaM Growth := do
  let proof ← withLocalDeclD `value (mkConst ``Nat) fun value => do
    let predicate ← mkLambdaFVars #[value] (mkAppN (mkConst ``CurveArithmeticPowerModel.Bounded)
      #[value,size,mkNatLit bound.coefficient,mkNatLit bound.degree])
    mkEqMPR (← mkCongrArg predicate equality) bound.proof
  return ⟨cost,bound.coefficient,bound.degree,proof⟩

private partial def derive (size : Expr) (conversions : Array Rule) (cost : Expr) (depth : Nat) : BuildM Growth := do
  if depth > 1024 then throwError "Arithmetic expression depth exceeded: {cost}"
  let cost := (← instantiateMVars cost).consumeMData
  if let some bound := (← get).cache[cost]? then return bound
  if (← get).visiting.contains cost then throwError "Cyclic arithmetic expression: {cost}"
  if (← get).steps > 20000 then throwError "Arithmetic expression node budget exceeded"
  modify fun state => {state with visiting := state.visiting.insert cost, steps := state.steps+1}
  phase ("node depth="++toString depth++" head="++toString cost.getAppFn.constName?++
    " steps="++toString (← get).steps)
  let result ← try deriveCore size conversions cost depth catch failure =>
    recursionFrame ("derive depth="++toString depth++" head="++toString cost.getAppFn.constName?++
      " steps="++toString (← get).steps) failure
    throw failure
  phase ("instantiate depth="++toString depth)
  let proof ← instantiateMVars result.proof
  let result := {result with cost, proof}
  modify fun state => {state with visiting := state.visiting.erase cost, cache := state.cache.insert cost result}
  return result

where
  deriveCore (size : Expr) (conversions : Array Rule) (cost : Expr) (depth : Nat) : BuildM Growth := do
    if let some result ← localBound? size cost then return result
    if let .letE _ _ value body _ := cost then
      return ← derive size conversions (body.instantiate1 value) (depth+1)
    let beta := cost.headBeta
    if beta != cost then return ← derive size conversions beta (depth+1)
    if let some reduced ← structuralStep? cost then
      if reduced != cost then return ← derive size conversions reduced (depth+1)
    if cost.getAppFn.isConstOf ``List.length then
      let values := cost.getAppArgs.back!
      let mut equality := none
      if values.getAppFn.isConstOf ``List.replicate then
        let args := values.getAppArgs
        equality := some (← mkAppOptM ``List.length_replicate #[none,some args[args.size-2]!,some args.back!])
      else if let some (left,right) := pair? values [``List.append,``HAppend.hAppend] then
        equality := some (← mkAppOptM ``List.length_append #[none,some left,some right])
      else if values.getAppFn.isConstOf ``List.map then
        let args := values.getAppArgs
        equality := some (← mkAppOptM ``List.length_map #[none,none,some args.back!,some args[args.size-2]!])
      else if values.getAppFn.isConstOf ``List.range then
        equality := some (← mkAppOptM ``List.length_range #[some values.getAppArgs.back!])
      if let some equation := equality then
        let rhs := (← inferType equation).getAppArgs.back!
        return ← equalProof size cost (← derive size conversions rhs (depth+1)) equation
      if let .letE _ _ value body _ := values then
        let expanded ← mkAppM ``List.length #[body.instantiate1 value]
        return ← derive size conversions expanded (depth+1)
      let beta := values.headBeta
      if beta != values then return ← derive size conversions (← mkAppM ``List.length #[beta]) (depth+1)
      if let some expanded ← unfoldDefinition? values then
        return ← derive size conversions (← mkAppM ``List.length #[expanded]) (depth+1)
    if cost.getAppFn.isConstOf ``Function.update then
      let args := cost.getAppArgs
      let registers := args[args.size-4]!
      let write := args[args.size-3]!
      let value := args[args.size-2]!
      let read := args[args.size-1]!
      let first ← derive size conversions value (depth+1)
      let second ← derive size conversions (mkApp registers read) (depth+1)
      let c := max first.coefficient second.coefficient
      let d := max first.degree second.degree
      let first ← weaken size first c d
      let second ← weaken size second c d
      let proof ← mkAppM ``CurveArithmeticRegisterModel.update_bound #[registers,write,value,read,size,
        mkNatLit c,mkNatLit d,first.proof,second.proof]
      return ⟨cost,c,d,proof⟩
    if let some value ← getNatValue? cost then
      return ⟨cost,value,0,← mkAppM ``CurveArithmeticPowerModel.constant_bound #[size,mkNatLit value]⟩
    if cost.getAppFn.isConstOf ``Int.toNat then
      let integer ← whnf cost.getAppArgs.back!
      let normalized := mkApp (mkConst ``Int.toNat) integer
      if normalized != cost then return ← derive size conversions normalized (depth+1)
    let head := cost.getAppFn.constName?
    for rule in conversions do
      if head == some rule.head then
        if let some result ← tryRule size conversions cost depth rule then return result
    if let some (left,right) := addition? cost then
      let first ← derive size conversions left (depth+1)
      let second ← derive size conversions right (depth+1)
      let proof ← mkAppM ``CurveArithmeticPowerModel.add #[left,right,size,
        mkNatLit first.coefficient,mkNatLit second.coefficient,mkNatLit first.degree,mkNatLit second.degree,
        first.proof,second.proof]
      return ← pack size cost (first.coefficient+second.coefficient) (max first.degree second.degree) proof
    if let some (left,right) := multiplication? cost then
      let first ← derive size conversions left (depth+1)
      let second ← derive size conversions right (depth+1)
      let proof ← mkAppM ``CurveArithmeticPowerModel.multiply #[left,right,size,
        mkNatLit first.coefficient,mkNatLit second.coefficient,mkNatLit first.degree,mkNatLit second.degree,
        first.proof,second.proof]
      return ← pack size cost (first.coefficient*second.coefficient) (first.degree+second.degree) proof
    if let some (base,exponent) := power? cost then
      let some count ← getNatValue? exponent | throwError "Unbounded numeric power: {cost}"
      let first ← derive size conversions base (depth+1)
      let proof ← mkAppM ``CurveArithmeticPowerModel.power #[base,size,
        mkNatLit first.coefficient,mkNatLit first.degree,mkNatLit count,first.proof]
      return ← pack size cost (first.coefficient^count) (first.degree*count) proof
    if cost.getAppFn.isConstOf ``Nat.succ then
      return ← derive size conversions (addExpr cost.getAppArgs.back! (mkNatLit 1)) (depth+1)
    if cost.getAppFn.isConstOf ``Nat.pred then
      let value := cost.getAppArgs.back!
      let first ← derive size conversions value (depth+1)
      let proof ← mkAppM ``CurveArithmeticPowerModel.subtract #[value,mkNatLit 1,size,
        mkNatLit first.coefficient,mkNatLit first.degree,first.proof]
      return ⟨cost,first.coefficient,first.degree,proof⟩
    for (args,conversion) in [(subtraction? cost,``CurveArithmeticPowerModel.subtract),
        (division? cost,``CurveArithmeticPowerModel.divide),
        (remainder? cost,``CurveArithmeticExpressionRules.remainder)] do
      if let some (left,right) := args then
        let first ← derive size conversions left (depth+1)
        let proof ← mkAppM conversion #[left,right,size,mkNatLit first.coefficient,mkNatLit first.degree,first.proof]
        return ⟨cost,first.coefficient,first.degree,proof⟩
    if let some (left,right) := maximum? cost then
      let first ← derive size conversions left (depth+1)
      let second ← derive size conversions right (depth+1)
      let proof ← mkAppM ``CurveArithmeticSubstitutionModel.maximum #[left,right,size,
        mkNatLit first.coefficient,mkNatLit second.coefficient,mkNatLit first.degree,mkNatLit second.degree,
        first.proof,second.proof]
      return ← pack size cost (max first.coefficient second.coefficient) (max first.degree second.degree) proof
    if let some (left,right) := minimum? cost then
      let saved : Meta.SavedState ← Meta.saveState
      let before ← get
      try
        let first ← derive size conversions left (depth+1)
        let proof ← mkAppM ``CurveArithmeticExpressionRules.minimum_left #[left,right,size,
          mkNatLit first.coefficient,mkNatLit first.degree,first.proof]
        return ⟨cost,first.coefficient,first.degree,proof⟩
      catch _ =>
        saved.restore
        set before
        let second ← derive size conversions right (depth+1)
        let proof ← mkAppM ``CurveArithmeticExpressionRules.minimum_right #[left,right,size,
          mkNatLit second.coefficient,mkNatLit second.degree,second.proof]
        return ⟨cost,second.coefficient,second.degree,proof⟩
    if cost.getAppFn.isConstOf ``Nat.size then
      return ← deriveBits size conversions cost cost.getAppArgs.back! depth
    if cost.getAppFn.isConstOf ``Nat.sqrt then
      let value := cost.getAppArgs.back!
      let first ← derive size conversions value (depth+1)
      let proof ← mkAppM ``CurveArithmeticExpressionRules.square_root #[value,size,
        mkNatLit first.coefficient,mkNatLit first.degree,first.proof]
      return ⟨cost,first.coefficient,first.degree,proof⟩
    if cost.getAppFn.isConstOf ``ite then
      let args := cost.getAppArgs
      let condition := args[1]!
      let first ← derive size conversions args[3]! (depth+1)
      let second ← derive size conversions args[4]! (depth+1)
      let c := max first.coefficient second.coefficient
      let d := max first.degree second.degree
      let first ← weaken size first c d
      let second ← weaken size second c d
      let proof ← mkAppOptM ``CurveArithmeticPowerModel.choose #[some condition,some args[2]!,
        some args[3]!,some args[4]!,some size,some (mkNatLit c),some (mkNatLit d),some first.proof,some second.proof]
      return ⟨cost,c,d,proof⟩
    if let some name := head then
      unless name.toString.startsWith "Cryptopals." do
        let reduced ← whnf cost
        if reduced != cost then return ← derive size conversions reduced (depth+1)
        throwError "Unsupported external arithmetic expression: {cost}"
      if let some expanded ← unfoldDefinition? cost then
        modify fun state => {state with unfolded := state.unfolded.push name}
        return ← derive size conversions expanded (depth+1)
    let reduced ← whnf cost
    if reduced != cost then return ← derive size conversions reduced (depth+1)
    throwError "No proved size/primitive conversion for: {cost}"

  tryRule (size : Expr) (conversions : Array Rule) (cost : Expr) (depth : Nat) (rule : Rule) : BuildM (Option Growth) := do
    let saved : Meta.SavedState ← Meta.saveState
    let before ← get
    try
      let info ← getConstInfo rule.name
      phase ("model telescope "++rule.name.toString)
      let (args,_,type) ← forallMetaTelescopeReducing info.type
      let some bound ← boundType? type | throwError "Not a model bound"
      phase ("model unify "++rule.name.toString)
      unless ← isDefEq bound.cost cost do throwError "Different model input"
      let radius ← instantiateMVars args[rule.sizeIndex]!
      unless radius.isMVar do throwError "Model size was not independent"
      let mut metrics : Array (MVarId × Growth) := #[]
      let mut direct : Array (MVarId × Expr) := #[]
      let mut allDirect := true
      for argument in args do
        let argument ← instantiateMVars argument
        if argument.isMVar && argument != radius then
          let some (metric,upper) := inequality? (← inferType argument) | throwError "Non-size model premise"
          unless upper == radius do throwError "Model premise is not an operand envelope"
          let metric ← instantiateMVars metric
          let mut exactHypothesis := none
          for declaration in (← getLCtx) do
            unless declaration.isImplementationDetail do
              if let some (left,right) := inequality? declaration.type then
                if left == metric && right == size then exactHypothesis := some declaration.toExpr
          if let some proof := exactHypothesis then direct := direct.push (argument.mvarId!,proof)
          else allDirect := false
          let produced ← derive size conversions metric (depth+1)
          metrics := metrics.push (argument.mvarId!,produced)
      let mut c := 0
      let mut d := 0
      for (_,metric) in metrics do
        c := max c metric.coefficient
        d := max d metric.degree
      let chosen := if allDirect then size else
        mkAppN (mkConst ``CurveArithmeticPowerModel.price) #[size,mkNatLit c,mkNatLit d]
      radius.mvarId!.assign chosen
      if allDirect then
        for (goal,proof) in direct do goal.assign proof
      else
        for (goal,metric) in metrics do
          goal.assign (← weaken size metric c d).proof
      phase ("model instantiate "++rule.name.toString)
      let proof ← normalizeLinear (← instantiateMVars (mkAppN (mkConst rule.name) args))
      if proof.hasMVar then throwError "Unresolved model premise"
      phase ("model envelope "++rule.name.toString)
      let result ← if allDirect then pack size cost rule.coefficient rule.degree proof else do
        let radiusProof ← mkAppM ``Nat.le_refl #[chosen]
        phase ("model rebase "++rule.name.toString)
        let rebased ← mkAppM ``CurveArithmeticSubstitutionModel.rebase #[cost,chosen,size,
          mkNatLit rule.coefficient,mkNatLit c,mkNatLit rule.degree,mkNatLit d,proof,radiusProof]
        phase ("model pack "++rule.name.toString)
        pack size cost (rule.coefficient*(c+1)^rule.degree) (d*rule.degree) rebased
      modify fun state => {state with usedRules := state.usedRules.push rule.name}
      return some result
    catch failure =>
      recursionFrame ("model "++rule.name.toString++" depth="++toString depth) failure
      saved.restore
      set before
      if failure.isMaxRecDepth then throw failure
      return none

  deriveBits (size : Expr) (conversions : Array Rule) (cost value : Expr) (depth : Nat) : BuildM Growth := do
    if let .letE _ _ bound body _ := value then
      return ← derive size conversions (bitsExpr (body.instantiate1 bound)) (depth+1)
    let beta := value.headBeta
    if beta != value then return ← derive size conversions (bitsExpr beta) (depth+1)
    if let some reduced ← structuralStep? value then
      if reduced != value then return ← derive size conversions (bitsExpr reduced) (depth+1)
    if value.getAppFn.isConstOf ``List.length || value.getAppFn.isConstOf ``Function.update then
      let bounded ← derive size conversions value (depth+1)
      let proof ← mkAppM ``CurveArithmeticPowerModel.bit_size #[value,size,
        mkNatLit bounded.coefficient,mkNatLit bounded.degree,bounded.proof]
      return ⟨cost,bounded.coefficient,bounded.degree,proof⟩
    if let some literal ← getNatValue? value then
      let width := literal.size
      return ⟨cost,width,0,← mkAppM ``CurveArithmeticPowerModel.constant_bound #[size,mkNatLit width]⟩
    if value.getAppFn.isConstOf ``Int.toNat then
      let integer ← whnf value.getAppArgs.back!
      let normalized := mkApp (mkConst ``Int.toNat) integer
      if normalized != value then return ← derive size conversions (bitsExpr normalized) (depth+1)
      let bounded ← derive size conversions value (depth+1)
      let proof ← mkAppM ``CurveArithmeticPowerModel.bit_size #[value,size,
        mkNatLit bounded.coefficient,mkNatLit bounded.degree,bounded.proof]
      return ⟨cost,bounded.coefficient,bounded.degree,proof⟩
    if value.getAppFn.isConstOf ``ite then
      let args := value.getAppArgs
      let first ← derive size conversions (bitsExpr args[3]!) (depth+1)
      let second ← derive size conversions (bitsExpr args[4]!) (depth+1)
      let c := max first.coefficient second.coefficient
      let d := max first.degree second.degree
      let first ← weaken size first c d
      let second ← weaken size second c d
      let proof ← mkAppOptM ``CurveArithmeticBitRelations.conditional_bits #[some args[1]!,some args[2]!,
        some args[3]!,some args[4]!,some size,some (mkNatLit c),some (mkNatLit d),some first.proof,some second.proof]
      return ⟨cost,c,d,proof⟩
    let mut upper := none
    if let some (left,right) := addition? value then
      upper := some (addExpr (addExpr (bitsExpr left) (bitsExpr right)) (mkNatLit 1),
        ← mkAppM ``CurveArithmeticExpressionRules.sum_bits #[left,right])
    else if let some (left,right) := multiplication? value then
      upper := some (addExpr (bitsExpr left) (bitsExpr right),
        ← mkAppM ``CurveArithmeticExpressionRules.product_bits #[left,right])
    else if let some (base,exponent) := power? value then
      upper := some (addExpr (mulExpr exponent (bitsExpr base)) (mkNatLit 1),
        ← mkAppM ``CurveArithmeticExpressionRules.power_bits #[base,exponent])
    else if let some (left,right) := subtraction? value then
      upper := some (bitsExpr left,← mkAppM ``CurveArithmeticExpressionRules.subtraction_bits #[left,right])
    else if let some (left,right) := division? value then
      upper := some (bitsExpr left,← mkAppM ``CurveArithmeticExpressionRules.division_bits #[left,right])
    else if let some (left,right) := remainder? value then
      upper := some (bitsExpr left,← mkAppM ``CurveArithmeticExpressionRules.remainder_bits #[left,right])
    else if let some (left,right) := maximum? value then
      upper := some (addExpr (addExpr (bitsExpr left) (bitsExpr right)) (mkNatLit 1),
        ← mkAppM ``CurveArithmeticBitRelations.maximum_bits #[left,right])
    else if let some (left,right) := minimum? value then
      upper := some (bitsExpr left,← mkAppM ``CurveArithmeticBitRelations.minimum_bits_left #[left,right])
    else if value.getAppFn.isConstOf ``Nat.sqrt then
      let original := value.getAppArgs.back!
      upper := some (bitsExpr original,← mkAppM ``CurveArithmeticExpressionRules.sqrt_bits #[original])
    else if value.getAppFn.isConstOf ``Nat.pred then
      let original := value.getAppArgs.back!
      upper := some (bitsExpr original,← mkAppM ``CurveArithmeticBitRelations.predecessor_bits #[original])
    else if value.getAppFn.isConstOf ``Nat.succ then
      let original := value.getAppArgs.back!
      upper := some (addExpr (bitsExpr original) (mkNatLit 2),
        ← mkAppM ``CurveArithmeticBitRelations.successor_bits #[original])
    if let some (expression,proof) := upper then
      return ← upperProof size cost expression (← derive size conversions expression (depth+1)) proof
    if value.getAppFn.isConstOf ``Int.natAbs then
      let integer := value.getAppArgs.back!
      if integer.getAppFn.isConstOf ``Neg.neg || integer.getAppFn.isConstOf ``Int.neg then
        let original := integer.getAppArgs.back!
        let magnitude := signedBitsExpr original
        let proof ← mkAppM ``CurveArithmeticBitRelations.signed_negation_bits #[original]
        return ← upperProof size cost magnitude (← derive size conversions magnitude (depth+1)) proof
      for (operands,conversion,extra) in [
          (multiplication? integer,``CurveArithmeticBitRelations.signed_product_bits,false),
          (addition? integer,``CurveArithmeticBitRelations.signed_sum_bits,true),
          (subtraction? integer,``CurveArithmeticBitRelations.signed_difference_bits,true)] do
        if let some (left,right) := operands then
          let total := addExpr (signedBitsExpr left) (signedBitsExpr right)
          let magnitude := if extra then addExpr total (mkNatLit 1) else total
          let proof ← mkAppM conversion #[left,right]
          return ← upperProof size cost magnitude (← derive size conversions magnitude (depth+1)) proof
      let integer ← whnf integer
      if integer.getAppFn.isConstOf ``Int.ofNat then
        return ← derive size conversions (bitsExpr integer.getAppArgs.back!) (depth+1)
      if integer.getAppFn.isConstOf ``Int.negSucc then
        return ← derive size conversions (bitsExpr (addExpr integer.getAppArgs.back! (mkNatLit 1))) (depth+1)
      let integerBits := bitsExpr (mkApp (mkConst ``Int.natAbs) integer)
      if integerBits != cost then return ← derive size conversions integerBits (depth+1)
    if value.getAppFn.isConstOf ``Nat.size then
      let first ← derive size conversions value (depth+1)
      return ⟨cost,first.coefficient,first.degree,← mkAppM ``CurveArithmeticPowerModel.bit_size
        #[value,size,mkNatLit first.coefficient,mkNatLit first.degree,first.proof]⟩
    if let some name := value.getAppFn.constName? then
      if name.toString.startsWith "Cryptopals." then
        if let some expanded ← unfoldDefinition? value then
          modify fun state => {state with unfolded := state.unfolded.push name}
          return ← derive size conversions (bitsExpr expanded) (depth+1)
    let reduced ← whnf value
    if reduced != value then return ← derive size conversions (bitsExpr reduced) (depth+1)
    let bounded ← derive size conversions value (depth+1)
    let proof ← mkAppM ``CurveArithmeticPowerModel.bit_size #[value,size,
      mkNatLit bounded.coefficient,mkNatLit bounded.degree,bounded.proof]
    return ⟨cost,bounded.coefficient,bounded.degree,proof⟩

elab "arithmetic_bound" tag:ident : tactic => do
  liftMetaTactic fun goal => goal.withContext do
    phase ("BEGIN "++tag.getId.toString)
    phase "goal type"
    let type ← instantiateMVars (← goal.getType)
    unless type.getAppFn.isConstOf ``CurveArithmeticPowerModel.Bounded do
      throwError "arithmetic_bound expects the declared Bounded predicate"
    let args := type.getAppArgs
    phase "rules"
    let conversions ← rules
    phase "derive"
    let (result,state) ← (derive args[1]! conversions args[0]! 0).run {}
    phase "constants"
    let mut targets := #[]
    for (expression,value) in [(args[2]!,result.coefficient),(args[3]!,result.degree)] do
      let expression ← instantiateMVars expression
      if expression.isMVar then expression.mvarId!.assign (mkNatLit value)
      let some target ← getNatValue? (← instantiateMVars expression) | throwError "Majorant constant must be a closed numeral"
      targets := targets.push target
    phase "weaken"
    let result ← weaken args[1]! result targets[0]! targets[1]!
    phase "assign"
    goal.assign result.proof
    phase "report"
    let report := Json.mkObj [
      ("coefficient",toJson (toString result.coefficient)),("degree",toJson result.degree),
      ("nodes",toJson state.steps),("rules",toJson (state.usedRules.toList.eraseDups.map Name.toString)),
      ("unfolded",toJson (state.unfolded.toList.eraseDups.map Name.toString)),
      ("interpretation",toJson "Proof-construction trace only; acceptance requires the source/name/kernel audit. Constants are closed numerals and all unsupported operations fail.")]
    IO.FS.writeFile ("../outputs/research/mathematics/expression-bound-"++tag.getId.toString++".json") (report.pretty++"\n")
    return []

end Cryptopals.CurveArithmeticExpressionEngine
