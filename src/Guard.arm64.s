// ============================================================================
//  Illuminate\Auth\SessionGuard — the demo login. The authenticated user's id
//  is kept in the session (S_USER); users come from the app's user provider (USER_PROVIDER).
//
//    Auth::attempt($credentials)  -> _auth_attempt(email, len, password, len)
//    Auth::login($user)           -> _auth_login(id)   (session regenerated)
//    Auth::logout()               -> _auth_logout()    (session invalidated)
//    auth()->check() / guest() / user() / id()  (@auth, @guest: Bridge/View)
//
//  There is one guard: a guard name (auth('web'), @auth('admin')) is accepted
//  and ignored.
// ============================================================================
.include "ingot.inc"
.include "session.inc"

// (table, passwords) _auth_users() — the app's user provider (USER_PROVIDER,
// the `users` registry: the highest order wins), or an empty table, so an
// app without one simply has no users. Clobbers only x0, x1, x9-x13.
FN _auth_users
    REG_BOUNDS x9, x10, users
    mov x11, #0                     // best record
1:  cmp x9, x10
    b.hs 3f
    cbz x11, 2f
    ldr x12, [x9, #16]
    ldr x13, [x11, #16]
    cmp x12, x13
    b.lt 21f
2:  mov x11, x9
21: add x9, x9, #REG_ENTRY
    b 1b
3:  cbz x11, 4f
    ldp x0, x1, [x11]
    ret
4:  LA x0, l_no_users
    mov x1, #0
    ret

// id _auth_attempt(email_ptr, email_len, pass_ptr, pass_len) — 0 on failure.
// Every user's password is compared in constant time (_session_ct_eq_slice), whether
// or not the email matched.
FN _auth_attempt
    ENTER
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    bl _auth_users
    ldr x24, [x0, #COLL_COUNT]
    ldr x25, [x0, #COLL_ROWS]
    mov x26, x1                     // password cursor
    mov x27, #0                     // matching id
    mov x28, #1                     // current id
1:  cmp x28, x24
    b.hi 9f
    mov x0, x19
    mov x1, x20
    ldr x2, [x25, #F_USER_EMAIL * 8]
    bl _core_slice_eq_cstr
    mov x23, x0                     // email matched (x23 free after setup)
    ldr x0, [x26]
    bl _core_str_len
    mov x1, x0
    ldr x0, [x26]
    mov x2, x21
    mov x3, x22
    bl _session_ct_eq_slice
    and x9, x0, x23
    cmp x9, #0
    csel x27, x28, x27, ne
    add x25, x25, #USER_FIELDS * 8
    add x26, x26, #8
    add x28, x28, #1
    b 1b
9:  mov x0, x27
    LEAVE

// void _auth_login(id) — session()->regenerate(), then remember the user
FN _auth_login
    ENTER
    mov x19, x0
    bl _session_regenerate
    TLDG x9, T_sess_cur
    cbz x9, 9f
    str x19, [x9, #S_USER]
9:  LEAVE

// void _auth_logout() — forget the user, invalidate the session
FN _auth_logout
    b _session_invalidate

// id _auth_id() — 0 for a guest (or a user id that no longer exists)
FN _auth_id
    TLDG x9, T_sess_cur
    mov x0, #0
    cbz x9, 1f
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    ldr x14, [x9, #S_USER]
    bl _auth_users                  // keeps x14
    ldr x10, [x0, #COLL_COUNT]
    cmp x14, x10
    csel x0, x14, xzr, ls
    ldp x29, x30, [sp], #16
1:  ret

// row _auth_user_row() — the user's row in the provider's table, or 0
FN _auth_user_row
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _auth_id
    cbz x0, 9f
    sub x14, x0, #1
    bl _auth_users                  // keeps x14
    ldr x10, [x0, #COLL_ROWS]
    mov x11, #USER_FIELDS * 8
    madd x0, x14, x11, x10
9:  ldp x29, x30, [sp], #16
    ret

// ---------------------------------------------------------------------------
//  auth() in views — OBJ_AUTH; methods are (t,a,b) handler(recv, argv, argc)
// ---------------------------------------------------------------------------
// auth($guard = null)
FN _auth_fn_auth
    mov x0, #V_OBJECT
    mov x1, #OBJ_AUTH
    mov x2, #0
    ret

// ->guard($name = null) — the one guard there is
FN _auth_aum_guard
    b _auth_fn_auth

FN _auth_aum_check
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _auth_id
    cmp x0, #0
    cset x1, ne
    mov x0, #V_BOOL
    mov x2, #0
    ldp x29, x30, [sp], #16
    ret

FN _auth_aum_guest
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _auth_id
    cmp x0, #0
    cset x1, eq
    mov x0, #V_BOOL
    mov x2, #0
    ldp x29, x30, [sp], #16
    ret

// ->id() — an int, null for a guest
FN _auth_aum_id
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _auth_id
    mov x1, x0
    mov x0, #V_INT
    cbnz x1, 1f
    mov x0, #V_NULL
1:  mov x2, #0
    ldp x29, x30, [sp], #16
    ret

// ->user() — the user's row (->id, ->name, ->email), null for a guest
FN _auth_aum_user
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _auth_user_row
    mov x14, x0
    bl _auth_users                  // keeps x14
    mov x1, x0
    mov x2, x14
    mov x0, #V_ROW
    cbnz x2, 1f
    mov x0, #V_NULL
    mov x1, #0
1:  ldp x29, x30, [sp], #16
    ret

// the users table of an app without a user provider: nobody
SECTION_CONST
.p2align 3
l_no_users:
    .quad 0, USER_FIELDS, l_no_users, 0
