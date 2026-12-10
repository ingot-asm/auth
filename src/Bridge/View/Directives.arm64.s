// ============================================================================
//  Auth's Blade directives — the Auth/View bridge: @auth, @guest, @elseauth,
//  @elseguest (registered in registry.s here). Uses Auth (_auth_id) and the
//  View directive API (_view_if_tail, _view_bd_else; include/view.inc).
// ============================================================================
.include "ingot.inc"
.include "view.inc"

// ---------------------------------------------------------------------------
//  @auth / @guest [('guard')] ... [@elseauth / @elseguest / @else] ... @endauth
//  — conditionals like @if (cursor handler(at, end))
// ---------------------------------------------------------------------------
FN _auth_bd_auth
    ENTER
    mov x20, x1
    bl _auth_id
    cmp x0, #0
    cset x0, ne
    mov x1, x20
    bl _view_if_tail
    LEAVE

FN _auth_bd_guest
    ENTER
    mov x20, x1
    bl _auth_id
    cmp x0, #0
    cset x0, eq
    mov x1, x20
    bl _view_if_tail
    LEAVE

// @elseauth / @elseguest reached from a branch that ran: like @else
FN _auth_bd_else_auth
    b _view_bd_else

// bool _auth_else_auth_cond() — does the @elseauth / @elseguest in _dir_tok hold
// (_view_if_tail calls this while looking for the branch to run)
FN _auth_else_auth_cond
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    TLA x9, T_dir_tok
    ldr x9, [x9, #DT_NLEN]
    cmp x9, #8                      // "elseauth"; "elseguest" is 9
    cset x10, eq
    str x10, [sp, #-16]!
    bl _auth_id
    ldr x10, [sp], #16
    cmp x0, #0
    cset x0, ne                     // authenticated
    eor x0, x0, x10
    eor x0, x0, #1                  // elseauth: authenticated; elseguest: not
    ldp x29, x30, [sp], #16
    ret
