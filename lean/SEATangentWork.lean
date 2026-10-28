import SEAWorkResult

set_option autoImplicit false

/-! Literal value/tangent bodies from SeaRegular.Jets and _jets. These
sequences retain failed work and price each repeated division separately.
The interface is instantiated by scalar arithmetic; quotient arithmetic
can use the same body without assuming that every divisor is a unit. -/
namespace Cryptopals.SEATangentWork

open SEAWorkResult SchoofCrtStepWork

abbrev Jet (T : Type*) := T × T

def Valid {T : Type*} (valid : T → Prop) (value : Jet T) : Prop :=
  valid value.1 ∧ valid value.2

structure Arithmetic (T : Type*) where
  constant : Int → Result T
  add : T → T → Result T
  sub : T → T → Result T
  mul : T → T → Result T
  div : T → T → Result T
  neg : T → Result T
  power : T → Nat → Result T

structure Prices where
  constant : Int → Nat
  add : Nat
  sub : Nat
  mul : Nat
  div : Nat
  neg : Nat
  power : Nat → Nat

structure Safe {T : Type*} (ops : Arithmetic T) (prices : Prices) (valid : T → Prop) : Prop where
  constant : ∀ n, Bounded valid (prices.constant n) (ops.constant n)
  add : ∀ a b, valid a → valid b → Bounded valid prices.add (ops.add a b)
  sub : ∀ a b, valid a → valid b → Bounded valid prices.sub (ops.sub a b)
  mul : ∀ a b, valid a → valid b → Bounded valid prices.mul (ops.mul a b)
  div : ∀ a b, valid a → valid b → Bounded valid prices.div (ops.div a b)
  neg : ∀ a, valid a → Bounded valid prices.neg (ops.neg a)
  power : ∀ a n, valid a → Bounded valid (prices.power n) (ops.power a n)

variable {T : Type*}

def constant (ops : Arithmetic T) (n : Int) : Result (Jet T) :=
  bind (ops.constant n) fun value =>
    bind (ops.constant 0) fun tangent => pure (value,tangent)

def componentwise (op : T → T → Result T) (a b : Jet T) : Result (Jet T) :=
  bind (op a.1 b.1) fun value =>
    bind (op a.2 b.2) fun tangent => pure (value,tangent)

def negative (ops : Arithmetic T) (a : Jet T) : Result (Jet T) :=
  bind (ops.neg a.1) fun value =>
    bind (ops.neg a.2) fun tangent => pure (value,tangent)

def product (ops : Arithmetic T) (a b : Jet T) : Result (Jet T) :=
  bind (ops.mul a.1 b.1) fun value =>
    bind (ops.mul a.2 b.1) fun left =>
      bind (ops.mul a.1 b.2) fun right =>
        bind (ops.add left right) fun tangent => pure (value,tangent)

def quotient (ops : Arithmetic T) (a b : Jet T) : Result (Jet T) :=
  bind (ops.div a.1 b.1) fun value =>
    bind (ops.mul value b.2) fun product =>
      bind (ops.sub a.2 product) fun numerator =>
        bind (ops.div numerator b.1) fun tangent => pure (value,tangent)

def exponentControl (n : Nat) : Nat :=
  charge n 0 + (if n=0 then 0 else charge n 1) + 3

def exponentControlBudget (bits : Nat) : Nat := 2*(2*(bits+1)+1)^2+3

def exponent (ops : Arithmetic T) (a : Jet T) (n : Nat) : Result (Jet T) :=
  let done := bind (ops.power a.1 n) fun value =>
    if n=0 then bind (ops.constant 0) fun tangent => pure (value,tangent)
    else bind (ops.constant n) fun coefficient =>
      bind (ops.power a.1 (n-1)) fun previous =>
        bind (ops.mul coefficient previous) fun scaled =>
          bind (ops.mul scaled a.2) fun tangent => pure (value,tangent)
  ⟨done.value,done.work+exponentControl n⟩

def exponentBudget (prices : Prices) (n : Nat) : Nat :=
  prices.power n +
    (if n=0 then prices.constant 0+2
      else prices.constant n+prices.power (n-1)+2*prices.mul+5)+
    exponentControlBudget n.size

theorem constant_bounded (ops : Arithmetic T) (prices : Prices) (valid : T → Prop)
    (safe : Safe ops prices valid) (n : Int) :
    Bounded (Valid valid) (prices.constant n+prices.constant 0+2) (constant ops n) := by
  have bound := bind_bounded valid (Valid valid) _ _ (ops.constant n) _ (safe.constant n)
    (fun value hv => bind_bounded valid (Valid valid) _ _ (ops.constant 0) _ (safe.constant 0)
      (fun tangent ht => pure_bounded (Valid valid) (value,tangent) ⟨hv,ht⟩))
  exact bounded_mono _ _ _ _ bound (by omega)

theorem componentwise_bounded (op : T → T → Result T) (valid : T → Prop) (price : Nat)
    (safe : ∀ a b, valid a → valid b → Bounded valid price (op a b))
    (a b : Jet T) (ha : Valid valid a) (hb : Valid valid b) :
    Bounded (Valid valid) (2*price+2) (componentwise op a b) := by
  have bound := bind_bounded valid (Valid valid) _ _ (op a.1 b.1) _ (safe _ _ ha.1 hb.1)
    (fun value hv => bind_bounded valid (Valid valid) _ _ (op a.2 b.2) _ (safe _ _ ha.2 hb.2)
      (fun tangent ht => pure_bounded (Valid valid) (value,tangent) ⟨hv,ht⟩))
  exact bounded_mono _ _ _ _ bound (by omega)

theorem add_bounded (ops : Arithmetic T) (prices : Prices) (valid : T → Prop)
    (safe : Safe ops prices valid) (a b : Jet T) (ha : Valid valid a) (hb : Valid valid b) :
    Bounded (Valid valid) (2*prices.add+2) (componentwise ops.add a b) :=
  componentwise_bounded ops.add valid prices.add safe.add a b ha hb

theorem sub_bounded (ops : Arithmetic T) (prices : Prices) (valid : T → Prop)
    (safe : Safe ops prices valid) (a b : Jet T) (ha : Valid valid a) (hb : Valid valid b) :
    Bounded (Valid valid) (2*prices.sub+2) (componentwise ops.sub a b) :=
  componentwise_bounded ops.sub valid prices.sub safe.sub a b ha hb

theorem negative_bounded (ops : Arithmetic T) (prices : Prices) (valid : T → Prop)
    (safe : Safe ops prices valid) (a : Jet T) (ha : Valid valid a) :
    Bounded (Valid valid) (2*prices.neg+2) (negative ops a) := by
  have bound := bind_bounded valid (Valid valid) _ _ (ops.neg a.1) _ (safe.neg _ ha.1)
    (fun value hv => bind_bounded valid (Valid valid) _ _ (ops.neg a.2) _ (safe.neg _ ha.2)
      (fun tangent ht => pure_bounded (Valid valid) (value,tangent) ⟨hv,ht⟩))
  exact bounded_mono _ _ _ _ bound (by omega)

theorem product_bounded (ops : Arithmetic T) (prices : Prices) (valid : T → Prop)
    (safe : Safe ops prices valid) (a b : Jet T) (ha : Valid valid a) (hb : Valid valid b) :
    Bounded (Valid valid) (3*prices.mul+prices.add+4) (product ops a b) := by
  have bound := bind_bounded valid (Valid valid) _ _ (ops.mul a.1 b.1) _ (safe.mul _ _ ha.1 hb.1)
    (fun value hv => bind_bounded valid (Valid valid) _ _ (ops.mul a.2 b.1) _ (safe.mul _ _ ha.2 hb.1)
      (fun left hl => bind_bounded valid (Valid valid) _ _ (ops.mul a.1 b.2) _ (safe.mul _ _ ha.1 hb.2)
        (fun right hr => bind_bounded valid (Valid valid) _ _ (ops.add left right) _ (safe.add _ _ hl hr)
          (fun tangent ht => pure_bounded (Valid valid) (value,tangent) ⟨hv,ht⟩))))
  exact bounded_mono _ _ _ _ bound (by omega)

theorem quotient_bounded (ops : Arithmetic T) (prices : Prices) (valid : T → Prop)
    (safe : Safe ops prices valid) (a b : Jet T) (ha : Valid valid a) (hb : Valid valid b) :
    Bounded (Valid valid) (2*prices.div+prices.mul+prices.sub+4) (quotient ops a b) := by
  have bound := bind_bounded valid (Valid valid) _ _ (ops.div a.1 b.1) _ (safe.div _ _ ha.1 hb.1)
    (fun value hv => bind_bounded valid (Valid valid) _ _ (ops.mul value b.2) _ (safe.mul _ _ hv hb.2)
      (fun product hp => bind_bounded valid (Valid valid) _ _ (ops.sub a.2 product) _ (safe.sub _ _ ha.2 hp)
        (fun numerator hn => bind_bounded valid (Valid valid) _ _ (ops.div numerator b.1) _ (safe.div _ _ hn hb.1)
          (fun tangent ht => pure_bounded (Valid valid) (value,tangent) ⟨hv,ht⟩))))
  exact bounded_mono _ _ _ _ bound (by omega)

theorem quotient_first_rejection (ops : Arithmetic T) (a b : Jet T)
    (failed : (ops.div a.1 b.1).value=none) :
    quotient ops a b=⟨none,(ops.div a.1 b.1).work+1⟩ :=
  bind_failure _ _ failed

theorem quotient_second_attempt (ops : Arithmetic T) (a b result : Jet T)
    (returned : (quotient ops a b).value=some result) :
    ∃ value product numerator,
      (ops.div a.1 b.1).value=some value ∧
      (ops.mul value b.2).value=some product ∧
      (ops.sub a.2 product).value=some numerator ∧
      (ops.div numerator b.1).value=some result.2 ∧ value=result.1 := by
  obtain ⟨value,hv,later⟩ := returned_bind _ _ _ returned
  obtain ⟨product,hp,later⟩ := returned_bind _ _ _ later
  obtain ⟨numerator,hn,later⟩ := returned_bind _ _ _ later
  obtain ⟨tangent,ht,last⟩ := returned_bind _ _ _ later
  have equal := Option.some.inj last
  change (value,tangent)=result at equal
  cases equal
  exact ⟨value,product,numerator,hv,hp,hn,ht,rfl⟩

theorem exponent_control_bound (n : Nat) :
    exponentControl n ≤ exponentControlBudget n.size := by
  have zero := charge_bound n 0 (n.size+1) (by simp) (by simp)
  have one := charge_bound n 1 (n.size+1) (by simp) (by simp)
  unfold exponentControl exponentControlBudget
  split <;> omega

theorem exponent_bounded (ops : Arithmetic T) (prices : Prices) (valid : T → Prop)
    (safe : Safe ops prices valid) (a : Jet T) (ha : Valid valid a) (n : Nat) :
    Bounded (Valid valid) (exponentBudget prices n) (exponent ops a n) := by
  let tailBudget := if n=0 then prices.constant 0+1
    else prices.constant n+prices.power (n-1)+2*prices.mul+4
  have tail : ∀ value, valid value → Bounded (Valid valid) tailBudget
      (if n=0 then bind (ops.constant 0) fun tangent => pure (value,tangent)
        else bind (ops.constant n) fun coefficient =>
          bind (ops.power a.1 (n-1)) fun previous =>
            bind (ops.mul coefficient previous) fun scaled =>
              bind (ops.mul scaled a.2) fun tangent => pure (value,tangent)) := by
    intro value hv
    split
    next zero =>
      have bound := bind_bounded valid (Valid valid) _ _ (ops.constant 0) _ (safe.constant 0)
        (fun tangent ht => pure_bounded (Valid valid) (value,tangent) ⟨hv,ht⟩)
      simpa only [tailBudget,zero,ite_true,Nat.add_zero] using bound
    next nonzero =>
      have bound := bind_bounded valid (Valid valid) _ _ (ops.constant n) _ (safe.constant n)
        (fun coefficient hc => bind_bounded valid (Valid valid) _ _ (ops.power a.1 (n-1)) _ (safe.power _ _ ha.1)
          (fun previous hp => bind_bounded valid (Valid valid) _ _ (ops.mul coefficient previous) _ (safe.mul _ _ hc hp)
            (fun scaled hs => bind_bounded valid (Valid valid) _ _ (ops.mul scaled a.2) _ (safe.mul _ _ hs ha.2)
              (fun tangent ht => pure_bounded (Valid valid) (value,tangent) ⟨hv,ht⟩))))
      apply bounded_mono _ _ _ _ bound
      simp only [tailBudget,nonzero,ite_false]
      omega
  have body := bind_bounded valid (Valid valid) _ _ (ops.power a.1 n) _ (safe.power _ _ ha.1) tail
  have control := exponent_control_bound n
  refine ⟨?_,body.2⟩
  change _+exponentControl n ≤ _
  have work := body.1
  unfold exponentBudget tailBudget at *
  split <;> split_ifs at work <;> omega

end Cryptopals.SEATangentWork
