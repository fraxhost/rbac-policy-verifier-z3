import z3
import json

# Load Input
with open("policy.json") as f:
    data = json.load(f)

# Domains
Users = data["users"]
Roles = data["roles"]
Resources = data["resources"]
Actions = data["actions"]

# Declare sorts
UserSort = z3.DeclareSort('User')
RoleSort = z3.DeclareSort('Role')
ResourceSort = z3.DeclareSort('Resource')
ActionSort = z3.DeclareSort('Action')

# Create Constants
user_consts = {u: z3.Const(u, UserSort) for u in Users}
role_consts = {r: z3.Const(r, RoleSort) for r in Roles}
res_consts = {r: z3.Const(r, ResourceSort) for r in Resources}
act_consts = {a: z3.Const(a, ActionSort) for a in Actions}

# 5. Define Relations
has_role = z3.Function('has_role', UserSort, RoleSort, z3.BoolSort())
permission = z3.Function('permission', RoleSort, ActionSort, ResourceSort, z3.BoolSort())
deny = z3.Function('deny', UserSort, ActionSort, ResourceSort, z3.BoolSort())

s = z3.Solver()

s.add(z3.Distinct(list(user_consts.values())))
s.add(z3.Distinct(list(role_consts.values())))
s.add(z3.Distinct(list(res_consts.values())))
s.add(z3.Distinct(list(act_consts.values())))

# TODO: Encode User-Role Assignments
user_roles_data = data["user_roles"]

for u in Users:
    assigned_roles = user_roles_data.get(u, [])
    
    for r in Roles:
        u_const = user_consts[u]
        r_const = role_consts[r]
        
        if r in assigned_roles:
            # The user explicitly has this role
            s.add(has_role(u_const, r_const) == True)
        else:
            # The user does NOT have this role
            s.add(has_role(u_const, r_const) == False)

# TODO: Encode permissions
permissions_data = data["permissions"]

for r in Roles:
    for a in Actions:
        for res in Resources:
            r_const = role_consts[r]
            a_const = act_consts[a]
            res_const = res_consts[res]
            
            # Check if this specific [Role, Action, Resource] combination exists in the JSON
            if [r, a, res] in permissions_data:
                s.add(permission(r_const, a_const, res_const) == True)
            else:
                s.add(permission(r_const, a_const, res_const) == False)

# TODO: Encode denies
denies_data = data["denies"]

for u in Users:
    for a in Actions:
        for res in Resources:
            u_const = user_consts[u]
            a_const = act_consts[a]
            res_const = res_consts[res]
            
            # Check if this specific [User, Action, Resource] combination exists in the JSON
            if [u, a, res] in denies_data:
                s.add(deny(u_const, a_const, res_const) == True)
            else:
                s.add(deny(u_const, a_const, res_const) == False)

# 9. Define Access Decision Function
# def is_allowed(u_c, a_c, r_c):
#     role = z3.Const('role_tmp', RoleSort)
#     return z3.And(
#         z3.Exists([role], z3.And(has_role(u_c, role), permission(role, a_c, r_c))),
#         z3.Not(deny(u_c, a_c, r_c))
#     )
    
# 9. Define Access Decision Function (FIXED)
def is_allowed(u_c, a_c, r_c):
    role = z3.Const('role_tmp', RoleSort)
    
    # THE FIX: Force 'role' to be strictly one of our known constants
    known_roles = z3.Or([role == rc for rc in role_consts.values()])
    
    return z3.And(
        z3.Exists([role], z3.And(
            known_roles,                  # Restrict the universe
            has_role(u_c, role), 
            permission(role, a_c, r_c)
        )),
        z3.Not(deny(u_c, a_c, r_c))
    )

# TODO: Evaluate requests
print("\nRequest Evaluation:")
requests_data = data["requests"]

for req in requests_data:
    u_str, a_str, res_str = req
    u_c = user_consts[u_str]
    a_c = act_consts[a_str]
    res_c = res_consts[res_str]
    
    s.push() # Save base solver state
    s.add(is_allowed(u_c, a_c, res_c))
    
    if s.check() == z3.sat:
        print(f"({u_str}, {a_str}, {res_str}) -> ALLOWED")
    else:
        s.pop() # Revert to base state to test the deny logic
        s.push() 
        
        # Check if an explicit deny exists for this exact request
        s.add(deny(u_c, a_c, res_c) == True)
        if s.check() == z3.sat:
            print(f"({u_str}, {a_str}, {res_str}) -> DENIED (explicit deny)")
        else:
            print(f"({u_str}, {a_str}, {res_str}) -> DENIED (no role)")
            
    s.pop() # Restore base state for the next request
    
# TODO: Detect conflicts
print("\nConflict Analysis:")
s.push()

# Create abstract variables
conflict_u = z3.Const('conflict_u', UserSort)
conflict_a = z3.Const('conflict_a', ActionSort)
conflict_res = z3.Const('conflict_res', ResourceSort)
conflict_r = z3.Const('conflict_r', RoleSort)

# THE FIX: Restrict the search to only the known entities
known_u = z3.Or([conflict_u == u_c for u_c in user_consts.values()])
known_a = z3.Or([conflict_a == a_c for a_c in act_consts.values()])
known_res = z3.Or([conflict_res == res_c for res_c in res_consts.values()])
known_r = z3.Or([conflict_r == r_c for r_c in role_consts.values()])

# A conflict occurs if a user has a role with permission, BUT is explicitly denied
conflict_condition = z3.And(
    known_u, known_a, known_res, known_r,  # Apply boundary constraints
    has_role(conflict_u, conflict_r),
    permission(conflict_r, conflict_a, conflict_res),
    deny(conflict_u, conflict_a, conflict_res) == True
)

s.add(conflict_condition)

if s.check() == z3.sat:
    m = s.model()
    print(f"Conflict found! User: {m[conflict_u]}, Action: {m[conflict_a]}, Resource: {m[conflict_res]}")
else:
    print("No conflicts found.")

s.pop()

# TODO: Over-permission analysis (Incorrectly Allowed)
print("\nOver-Permission Analysis:")
s.push()

# Abstract variables for the test
op_u = z3.Const('op_u', UserSort)
op_a = z3.Const('op_a', ActionSort)
op_res = z3.Const('op_res', ResourceSort)
role_tmp = z3.Const('role_op', RoleSort)

# 1. Enforce boundaries to prevent Z3 from inventing fake entities
known_u = z3.Or([op_u == u_c for u_c in user_consts.values()])
known_a = z3.Or([op_a == a_c for a_c in act_consts.values()])
known_res = z3.Or([op_res == r_c for r_c in res_consts.values()])
known_r = z3.Or([role_tmp == r_c for r_c in role_consts.values()])

# 2. Target specific scope: Read/Write on File1/File2
target_actions = z3.Or(op_a == act_consts["Read"], op_a == act_consts["Write"])
target_resources = z3.Or(op_res == res_consts["File1"], op_res == res_consts["File2"])

# 3. The Violation Condition: 
# The request is ALLOWED...
is_allowed_condition = is_allowed(op_u, op_a, op_res)

# ...BUT the user lacks the explicit permission (no valid role grants it).
lacks_explicit_permission = z3.Not(
    z3.Exists([role_tmp], z3.And(
        known_r,
        has_role(op_u, role_tmp),
        permission(role_tmp, op_a, op_res)
    ))
)

# Apply all constraints to the solver
s.add(known_u, known_a, known_res)
s.add(target_actions)
s.add(target_resources)
s.add(is_allowed_condition)
s.add(lacks_explicit_permission)

# Evaluate
if s.check() == z3.sat:
    m = s.model()
    print(f"Violation: Over-permission! {m[op_u]} can {m[op_a]} {m[op_res]} without valid role permissions.")
else:
    print("No over-permissions found.")

s.pop()