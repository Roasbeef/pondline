import Security

/-
Prints the axioms of every main theorem. `check.sh` fails unless each line
names only `propext`, `Classical.choice` and `Quot.sound`.
-/

open Pondline.Security

#print axioms Hybrid.run_keepFirst
#print axioms Hybrid.run_keepSecond
#print axioms Hybrid.unforgeable_le_first
#print axioms Hybrid.unforgeable_le_second
#print axioms Hybrid.unforgeable_le_min
#print axioms Pondline.Room.agree_or_collide
#print axioms Pondline.Room.agree_or_collide_run
#print axioms Pondline.Room.agree_or_collide_from
#print axioms Pondline.Room.verified_of_writtenBy
