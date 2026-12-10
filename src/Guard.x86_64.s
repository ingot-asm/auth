# ============================================================================
#  Illuminate\Auth\SessionGuard — the demo login. The authenticated user's id
#  is kept in the session (S_USER); users come from the app's user provider (USER_PROVIDER).
#
#    Auth::attempt($credentials)  -> _auth_attempt(email, len, password, len)
#    Auth::login($user)           -> _auth_login(id)   (session regenerated)
#    Auth::logout()               -> _auth_logout()    (session invalidated)
#    auth()->check() / guest() / user() / id()  (@auth, @guest: Bridge/View)
#
#  There is one guard: a guard name (auth('web'), @auth('admin')) is accepted
#  and ignored.
# ============================================================================
.include "ingot.inc"
.include "session.inc"

# (table, passwords) _auth_users() — the app's user provider (USER_PROVIDER,
# the `users` registry: the highest order wins), or an empty table, so an
# app without one simply has no users. Clobbers only rax, rdx, rsi, rdi,
# rcx, r8.
FN _auth_users
    REG_BOUNDS rsi, rdi, users
    xor ecx, ecx                            # best record
1:  cmp rsi, rdi
    jae 3f
    test rcx, rcx
    jz 2f
    mov r8, qword ptr [rsi + 16]
    cmp r8, qword ptr [rcx + 16]
    jl 21f
2:  mov rcx, rsi
21: add rsi, REG_ENTRY
    jmp 1b
3:  test rcx, rcx
    jz 4f
    mov rax, qword ptr [rcx]
    mov rdx, qword ptr [rcx + 8]
    ret
4:  LA rax, l_no_users
    xor edx, edx
    ret

# id _auth_attempt(email_ptr, email_len, pass_ptr, pass_len) — 0 on failure.
# Every user's password is compared in constant time (_session_ct_eq_slice), whether
# or not the email matched.
FN _auth_attempt
    ENTER 48                                # [rsp] email ptr, +8 email len,
    mov qword ptr [rsp], rdi                # +16 pass ptr, +24 pass len,
    mov qword ptr [rsp + 8], rsi            # +32 user count
    mov qword ptr [rsp + 16], rdx
    mov qword ptr [rsp + 24], rcx
    call _auth_users
    mov rcx, qword ptr [rax + COLL_COUNT]
    mov qword ptr [rsp + 32], rcx
    mov rbx, qword ptr [rax + COLL_ROWS]    # row cursor
    mov r12, rdx                            # password cursor
    xor r14d, r14d                          # matching id
    mov r13d, 1                             # current id
1:  cmp r13, qword ptr [rsp + 32]
    ja 9f
    mov rdi, qword ptr [rsp]
    mov rsi, qword ptr [rsp + 8]
    mov rdx, qword ptr [rbx + F_USER_EMAIL * 8]
    call _core_slice_eq_cstr
    mov r15, rax                            # email matched
    mov rdi, qword ptr [r12]
    call _core_str_len
    mov rsi, rax
    mov rdi, qword ptr [r12]
    mov rdx, qword ptr [rsp + 16]
    mov rcx, qword ptr [rsp + 24]
    call _session_ct_eq_slice
    and rax, r15
    cmovnz r14, r13
    add rbx, USER_FIELDS * 8
    add r12, 8
    inc r13
    jmp 1b
9:  mov rax, r14
    LEAVE

# void _auth_login(id) — session()->regenerate(), then remember the user
FN _auth_login
    ENTER
    mov rbx, rdi
    call _session_regenerate
    TLDG rax, T_sess_cur
    test rax, rax
    jz 9f
    mov qword ptr [rax + S_USER], rbx
9:  LEAVE

# void _auth_logout() — forget the user, invalidate the session
FN _auth_logout
    jmp _session_invalidate

# id _auth_id() — 0 for a guest (or a user id that no longer exists)
FN _auth_id
    TLDG rcx, T_sess_cur
    xor eax, eax
    test rcx, rcx
    jz 1f
    push qword ptr [rcx + S_USER]
    call _auth_users
    pop rcx                                 # the user id
    mov rax, qword ptr [rax + COLL_COUNT]
    xor edx, edx
    cmp rcx, rax
    cmova rcx, rdx
    mov rax, rcx
1:  ret

# row _auth_user_row() — the user's row in the provider's table, or 0
FN _auth_user_row
    push rbp
    mov rbp, rsp
    call _auth_id
    test rax, rax
    jz 9f
    dec rax
    imul rax, rax, USER_FIELDS * 8
    push rax
    call _auth_users
    pop rcx
    add rcx, qword ptr [rax + COLL_ROWS]
    mov rax, rcx
9:  pop rbp
    ret

# ---------------------------------------------------------------------------
#  auth() in views — OBJ_AUTH; methods are (t,a,b) handler(recv, argv, argc)
# ---------------------------------------------------------------------------
# auth($guard = null)
FN _auth_fn_auth
    mov eax, V_OBJECT
    mov edx, OBJ_AUTH
    xor ecx, ecx
    ret

# ->guard($name = null) — the one guard there is
FN _auth_aum_guard
    jmp _auth_fn_auth

FN _auth_aum_check
    push rbp
    mov rbp, rsp
    call _auth_id
    xor edx, edx
    test rax, rax
    setne dl
    mov eax, V_BOOL
    xor ecx, ecx
    pop rbp
    ret

FN _auth_aum_guest
    push rbp
    mov rbp, rsp
    call _auth_id
    xor edx, edx
    test rax, rax
    sete dl
    mov eax, V_BOOL
    xor ecx, ecx
    pop rbp
    ret

# ->id() — an int, null for a guest
FN _auth_aum_id
    push rbp
    mov rbp, rsp
    call _auth_id
    mov rdx, rax
    mov eax, V_INT
    test rdx, rdx
    jnz 1f
    mov eax, V_NULL
1:  xor ecx, ecx
    pop rbp
    ret

# ->user() — the user's row (->id, ->name, ->email), null for a guest
FN _auth_aum_user
    push rbp
    mov rbp, rsp
    call _auth_user_row
    push rax
    call _auth_users
    mov rdx, rax                            # the provider's table
    pop rcx
    mov eax, V_ROW
    test rcx, rcx
    jnz 1f
    mov eax, V_NULL
    xor edx, edx
1:  pop rbp
    ret

# the users table of an app without a user provider: nobody
SECTION_CONST
.p2align 3
l_no_users:
    .quad 0, USER_FIELDS, l_no_users, 0
