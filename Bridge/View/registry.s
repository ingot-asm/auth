// ============================================================================
//  The Auth/View bridge's registrations (include/registry.inc): the auth
//  conditionals (Directives.<arch>.s). @endauth / @endguest close like @endif.
// ============================================================================
.include "ingot.inc"

DIRECTIVE "auth", _bd_auth, DK_OPEN
DIRECTIVE_ELSE "elseauth", _bd_else_auth, _else_auth_cond
DIRECTIVE "endauth", _bd_end, DK_CLOSE
DIRECTIVE "guest", _bd_guest, DK_OPEN
DIRECTIVE_ELSE "elseguest", _bd_else_auth, _else_auth_cond
DIRECTIVE "endguest", _bd_end, DK_CLOSE
