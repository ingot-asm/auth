// ============================================================================
//  Auth's registrations (include/registry.inc): auth() and the guard object
//  it returns (Guard.<arch>.s). The Blade directives are in
//  Bridge/View/registry.s.
// ============================================================================
.include "ingot.inc"

HELPER "auth", _fn_auth

OBJ_CLASS OBJ_AUTH                      /* auth(), auth()->guard() */
METHOD OBJ_AUTH, "check", _aum_check
METHOD OBJ_AUTH, "guest", _aum_guest
METHOD OBJ_AUTH, "id", _aum_id
METHOD OBJ_AUTH, "user", _aum_user
METHOD OBJ_AUTH, "guard", _aum_guard
