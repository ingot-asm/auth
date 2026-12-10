// ============================================================================
//  The Auth/View bridge's registrations (include/registry.inc): the auth
//  conditionals (Directives.<arch>.s). @endauth / @endguest close like @endif.
// ============================================================================
.include "ingot.inc"
.include "view.inc"

DIRECTIVE "auth", _auth_bd_auth, DK_OPEN
DIRECTIVE_ELSE "elseauth", _auth_bd_else_auth, _auth_else_auth_cond
DIRECTIVE "endauth", _view_bd_end, DK_CLOSE
DIRECTIVE "guest", _auth_bd_guest, DK_OPEN
DIRECTIVE_ELSE "elseguest", _auth_bd_else_auth, _auth_else_auth_cond
DIRECTIVE "endguest", _view_bd_end, DK_CLOSE
