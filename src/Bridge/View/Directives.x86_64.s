# ============================================================================
#  Auth's Blade directives — the Auth/View bridge: @auth, @guest, @elseauth,
#  @elseguest (registered in registry.s here). Uses Auth (_auth_id) and the
#  View directive API (_view_if_tail, _view_bd_else; include/view.inc).
# ============================================================================
.include "ingot.inc"
.include "view.inc"

# ---------------------------------------------------------------------------
#  @auth / @guest [('guard')] ... [@elseauth / @elseguest / @else] ... @endauth
#  — conditionals like @if (cursor handler(at, end))
# ---------------------------------------------------------------------------
FN _auth_bd_auth
    ENTER
    mov r12, rsi
    call _auth_id
    xor edi, edi
    test rax, rax
    setne dil
    mov rsi, r12
    call _view_if_tail
    LEAVE

FN _auth_bd_guest
    ENTER
    mov r12, rsi
    call _auth_id
    xor edi, edi
    test rax, rax
    sete dil
    mov rsi, r12
    call _view_if_tail
    LEAVE

# @elseauth / @elseguest reached from a branch that ran: like @else
FN _auth_bd_else_auth
    jmp _view_bd_else

# bool _auth_else_auth_cond() — does the @elseauth / @elseguest in _dir_tok hold
# (_view_if_tail calls this while looking for the branch to run)
FN _auth_else_auth_cond
    push rbp
    mov rbp, rsp
    push rbx
    sub rsp, 8
    TLA rax, T_dir_tok
    xor ebx, ebx
    cmp qword ptr [rax + DT_NLEN], 8        # "elseauth"; "elseguest" is 9
    sete bl
    call _auth_id
    xor ecx, ecx
    test rax, rax
    setne cl                                # authenticated
    mov eax, ecx
    xor eax, ebx
    xor eax, 1                              # elseauth: authenticated; elseguest: not
    add rsp, 8
    pop rbx
    pop rbp
    ret
