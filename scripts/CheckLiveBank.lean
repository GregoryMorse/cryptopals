import CheckIntegerWorkspace

/-! A lossless store for the non-diagnostic mathematical calculation.
    A fixed set of register rows permits all local computations to
    coexist. Length sentinels keep empty groups and zero fields distinct. -/

set_option autoImplicit false

namespace Cryptopals.LiveBank

open IntegerWorkspace IntervalWorkspace IntervalStorage IntervalArithmetic
open IntervalBudget IntegerBoundary FixedXor RSAEntry SRP

variable {v n b d bits len : ℕ}

def limit (v : ℕ) := 2 ^ reg v

/-- Arithmetic facts shared across the two concrete widths. -/
structure Size (n b d v bits len : ℕ) : Prop where
  shape : Profile (2^v) d n b
  width : 2^d = 4*b
  full : 32768*b ≤ n
  base : 2^255 ≤ n
  high : n < 2^bits
  bytes : bits = 8*len
  positive : 0 < bits
  contain : bits ≤ reg v
  products : n*n < limit v
  endpoints : 32*b*b+1 < limit v
  population : 185*2^d < limit v
  scan : (2^v)*(2^v)+2^v+4000010 < limit v
  cursors : 2000001*(d+1)+4000010 < limit v

theorem Size.head (h : Size n b d v bits len) :
    0 < n ∧ n < limit v ∧ 4000010 < limit v ∧ 8*b ≤ 2^v ∧
    2^v + 4000009 < limit v ∧ 2^d < limit v := by
  have large := h.shape.large
  have full := h.full
  have width := h.width
  have room := h.shape.room
  have scan := h.scan
  have high := h.high.trans_le (Nat.pow_le_pow_right (by decide : 0 < 2) h.contain)
  change n < limit v at high
  omega

/-- Each row has up to 32 signed entries, including any local counters. -/
def Row (v : ℕ) (xs : List ℤ) := xs.length ≤ 32 ∧ ∀ z ∈ xs, z.natAbs < limit v

theorem empty (v : ℕ) : Row v [] := by simp [Row]

def rowBits (v : ℕ) := 1+32*(reg v+1)

def rowCode (v : ℕ) (xs : List ℤ) := digits (reg v+1) (xs.map signed)

theorem signed_row {xs : List ℤ} (h : Row v xs) :
    IntervalWorkspace.Small (reg v+1) (xs.map signed) := by
  intro x mem
  obtain ⟨z,hz,rfl⟩ := List.mem_map.mp mem
  exact signed_fits (h.2 z hz)

theorem row_fits {xs : List ℤ} (h : Row v xs) : rowCode v xs < 2^rowBits v :=
  list_limit (signed_row h) (by rw [List.length_map]; exact h.1)

theorem row_inj {xs ys : List ℤ} (h : Row v xs) (g : Row v ys)
    (same : rowCode v xs = rowCode v ys) : xs = ys := by
  have eq := digits_inj (Nat.succ_pos _) (signed_row h) (signed_row g) same
  exact List.map_injective_iff.mpr (fun _ _ => signed_inj) eq

/-- A byte identifies the active case and the return point. Row order is
    fixed. Each row, even an empty one, has its own length marker. -/
structure Machine where
  payload : Payload
  tag : Fin 256
  rows : List (List ℤ)

structure Valid (d v bits len : ℕ) (p : Machine) : Prop where
  payload : Ready d v bits len p.payload
  count : p.rows.length ≤ 12
  locals : ∀ row ∈ p.rows, Row v row

def extra (v : ℕ) := 1+12*rowBits v
def space (d v bits len : ℕ) := amount d v bits len + 8 + extra v
def encode (d v bits len : ℕ) (p : Machine) :=
  put (put (code d v bits len p.payload) p.tag.val 8)
    (digits (rowBits v) (p.rows.map (rowCode v))) (extra v)

variable {p r : Machine}

theorem locals_fit (h : Valid d v bits len p) :
    IntervalWorkspace.Small (rowBits v) (p.rows.map (rowCode v)) := by
  intro x mem
  obtain ⟨xs,hx,rfl⟩ := List.mem_map.mp mem
  exact row_fits (h.locals xs hx)

theorem locals_bound (h : Valid d v bits len p) :
    digits (rowBits v) (p.rows.map (rowCode v)) < 2^extra v :=
  list_limit (locals_fit h) (by rw [List.length_map]; exact h.count)

theorem machine_fits (h : Valid d v bits len p) :
    encode d v bits len p < 2^space d v bits len :=
  put_fits (put_fits (code_bound h.payload) p.tag.isLt) (locals_bound h)

private theorem local_inj {xs ys : List (List ℤ)} (h : ∀ x ∈ xs, Row v x)
    (g : ∀ y ∈ ys, Row v y) (eq : xs.map (rowCode v) = ys.map (rowCode v)) : xs = ys := by
  induction xs generalizing ys with
  | nil => simpa using eq.symm
  | cons a xs ih =>
    cases ys with
    | nil => simp at eq
    | cons b ys =>
      simp only [List.map_cons,List.cons.injEq] at eq
      have head := row_inj (h a (by simp)) (g b (by simp)) eq.1
      have tail := ih (fun z hz => h z (List.mem_cons_of_mem _ hz))
        (fun z hz => g z (List.mem_cons_of_mem _ hz)) eq.2
      rw [head,tail]

theorem machine_inj (room : 0 < bits) (h : Valid d v bits len p) (g : Valid d v bits len r)
    (eq : encode d v bits len p = encode d v bits len r) : p = r := by
  unfold encode at eq
  obtain ⟨top,localEq⟩ := put_inj (locals_bound h) (locals_bound g) eq
  obtain ⟨core,tag⟩ := put_inj (show p.tag.val < 2^8 from p.tag.isLt)
    (show r.tag.val < 2^8 from r.tag.isLt) top
  have payload := IntegerWorkspace.code_inj room h.payload g.payload core
  have pc := Fin.ext tag
  have pos : 0 < rowBits v := by unfold rowBits; omega
  have rows := local_inj h.locals g.locals (digits_inj pos (locals_fit h) (locals_fit g) localEq)
  cases p
  cases r
  simp only at payload pc rows
  rw [payload,pc,rows]

/-- Arbitrary simultaneous interruptions. The inputs describe positions
    of the component recursions, with no assumed storage or code bound.
    The two Euclidean evaluations may use different arguments. -/
inductive Suspension (n b d v bits len : ℕ) (snap : Snapshot) : Payload → Prop
  | atPoint {c m a r i k s t e x j arg modulus left right other divisor value l y : ℕ}
      {adds parity qs : List ℕ} {bytes : List Byte} {base : Fin n}
      {st : EuclidCoefficientInvariant.State}
      (box : Box (2^v) c m a r) (narrow : m < 2^d)
      (floor : IntervalWorkspace.Pending c m a r i k s t adds)
      (exponent : e < 2^bits) (canonical : x < n) (power : Halves e j parity)
      (input : arg < 2^bits) (modBound : modulus < 2^bits)
      (pair : IntegerEuclid.Pending arg modulus left right qs)
      (iterArg : other < 2^bits) (pos : 0 < divisor) (iterBound : divisor < 2^bits)
      (loop : st ∈ EuclidInverseTrace.trace (EuclidCoefficientInvariant.initial other divisor))
      (capacity : value < 256^len) (path : IntegerBoundary.Pending len value l y bytes) :
      Suspension n b d v bits len snap
        ⟨⟨snap,adds,parity,registers i k s t n e x base.val j⟩,
          qs,pairFields left right ++ loopFields st,bytes,fixedBytes len value⟩

theorem suspended {snap : Snapshot} {data : Payload} (h : Size n b d v bits len)
    (lists : IntervalStorage.Valid d snap)
    (run : Suspension n b d v bits len snap data) : Ready d v bits len data := by
  cases run with
  | @atPoint c m a r i k s t e x j arg modulus left right other divisor value l y adds parity
      qs bytes base st box narrow floor exp canonical power input modBound pair _ pos iterBound
      loop capacity path =>
    have inner := live_image lists box narrow floor h.head.1 h.products exp h.contain
      canonical base power
    have ok := EuclidInverseTrace.trace_valid divisor _
      (EuclidCoefficientInvariant.initial_valid other divisor pos) st loop
    obtain ⟨_,length,_,_⟩ := pending_bytes capacity path
    refine ⟨inner,(IntegerEuclid.pending_bounds input modBound pair).2.2.1,
      (IntegerEuclid.stack_price input modBound pair).1,?_,le_rfl,
      show bytes.length ≤ len by omega,fixed_bytes_length _ _⟩
    intro z member
    rcases List.mem_append.mp member with leftMem|rightMem
    · exact pair_fits h.positive input modBound pair z leftMem
    · exact loop_fits iterBound ok z rightMem

/-- No recursive operation active. The fixed result buffer is still
    present and may contain any value of the admitted width. -/
def idle (snap : Snapshot) (len value : ℕ) : Payload :=
  ⟨⟨snap,[],[],[]⟩,[],[],[],fixedBytes len value⟩

theorem idle_ready {snap : Snapshot} (lists : IntervalStorage.Valid d snap) (value : ℕ) :
    Ready d v bits len (idle snap len value) := by
  refine ⟨⟨lists,?_,?_,?_,Nat.zero_le _,Nat.zero_le _,Nat.zero_le _⟩,?_,Nat.zero_le _,
    ?_,Nat.zero_le _,Nat.zero_le _,fixed_bytes_length _ _⟩ <;>
      simp [idle,IntervalWorkspace.Small,IntegerWorkspace.Fits]

theorem size256 (h : 2^255 ≤ n ∧ n < 2^256) : Size n (2^240) 242 263 256 32 := by
  have shape : Profile (2^263) 242 n (2^240) := by constructor <;> omega
  exact ⟨shape,by decide +kernel,by omega,h.1,h.2,rfl,by decide,by decide,
    power_room h.2 (by decide),by decide +kernel,by decide +kernel,by decide +kernel,
    by decide +kernel⟩

set_option exponentiation.threshold 800 in
theorem size768 (h : 2^767 ≤ n ∧ n < 2^768) : Size n (2^752) 754 775 768 96 := by
  have shape : Profile (2^775) 754 n (2^752) := by constructor <;> omega
  have lower : 2^255 ≤ n := by omega
  exact ⟨shape,by decide +kernel,by omega,lower,h.2,rfl,by decide,by decide,
    power_room h.2 (by decide),by decide +kernel,by decide +kernel,by decide +kernel,
    by decide +kernel⟩

#print axioms Size.head
#print axioms empty
#print axioms signed_row
#print axioms row_fits
#print axioms row_inj
#print axioms locals_fit
#print axioms locals_bound
#print axioms machine_fits
#print axioms machine_inj
#print axioms suspended
#print axioms idle_ready
#print axioms size256
#print axioms size768

end Cryptopals.LiveBank
