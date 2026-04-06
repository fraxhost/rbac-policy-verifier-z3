# RBAC Policy Verifier using Z3

This project implements a formal verification engine for a Role-Based Access Control (RBAC) system. It uses the Z3 Satisfiability Modulo Theories (SMT) solver to model access policies, evaluate requests, and mathematically prove the absence or presence of security vulnerabilities such as policy conflicts and over-permissions.

---

## Prerequisites

* **Python:** Version 3.6 or higher.
* **Z3 Theorem Prover:** Python bindings for Z3.

Install the required dependency using pip:

```bash
pip install z3-solver
```

---

## Usage

1. Ensure both `rbac_policy_verifier.py` and `policy.json` are in the same directory.
2. Execute the verifier:

```bash
python rbac_policy_verifier.py
```

---

## System Architecture

The verifier translates the JSON policy definitions into first-order logic.

### 1. Domains (Sorts)

The system defines four uninterpreted sorts to represent the entities:

* `UserSort`
* `RoleSort`
* `ResourceSort`
* `ActionSort`

The program strictly enforces mutual exclusivity (`z3.Distinct`) among the constants within these domains to prevent the solver from equating distinct entities (e.g., ensuring $Alice \neq Bob$).

### 2. Relations

Access control state is modeled using boolean-returning functions:

* $has\_role(User, Role) \rightarrow Bool$
* $permission(Role, Action, Resource) \rightarrow Bool$
* $deny(User, Action, Resource) \rightarrow Bool$

### 3. Closed-World Assumption

Z3 uses an open-world assumption by default. To prevent the solver from inventing permissions to satisfy a query, the script iterates through the input data and explicitly asserts $False$ for any entity relationship not defined in the JSON configuration.

### 4. Access Decision Logic

A request is granted if and only if the user holds a role that permits the action, and no explicit deny rule overrides it.

The formal evaluation function is defined as:
$$is\_allowed(u, a, res) \iff \exists r \in Roles \cdot (has\_role(u, r) \land permission(r, a, res)) \land \neg deny(u, a, res)$$

*Note: The implementation utilizes a `known_roles` boundary constraint within the existential quantifier to prevent domain leakage (the solver inventing phantom roles).*

---

## Configuration (`policy.json`)

The system reads the access control matrix from `policy.json`.

| Key | Type | Description |
| :--- | :--- | :--- |
| `users` | Array | List of system users (e.g., `["Alice", "Bob"]`). |
| `roles` | Array | List of available roles (e.g., `["Admin"]`). |
| `resources` | Array | List of target assets (e.g., `["File1"]`). |
| `actions` | Array | List of actionable operations (e.g., `["Read", "Write"]`). |
| `user_roles` | Dictionary | Maps users to a list of assigned roles. |
| `permissions` | Array of Lists | Defines role capabilities. Format: `[Role, Action, Resource]`. |
| `denies` | Array of Lists | Defines explicit restriction overriding any role allow. Format: `[User, Action, Resource]`. |
| `requests` | Array of Lists | Specific access requests to evaluate during runtime. Format: `[User, Action, Resource]`. |

---

## Analysis Modules

The program executes three primary verification tasks.

### 1. Request Evaluation

Evaluates the predefined tuples in the `requests` array against the solver stack.

* Outputs `ALLOWED` if the criteria are met.
* Outputs `DENIED (explicit deny)` if an overriding deny rule blocked the request.
* Outputs `DENIED (no role)` if the user lacks the requisite role mapping.

### 2. Conflict Analysis

Detects structural contradictions within the policy logic. A conflict is defined mathematically as a state where a valid role-based permission and an explicit user deny exist simultaneously for the same action and resource:
$$Conflict \iff allow(u, a, res) \land deny(u, a, res)$$
If $sat$, the solver extracts and prints the specific entities causing the contradiction.

### 3. Over-Permission Analysis

Verifies the integrity of the access control engine itself. It searches the entire domain for a scenario where a request evaluates to `ALLOWED`, but no valid role assignment exists to justify it.
$$Violation \iff is\_allowed(u, a, res) \land \neg (\exists r \in Roles \cdot has\_role(u, r) \land permission(r, a, res))$$
A $sat$ result here indicates a critical logic flaw (domain leakage) in the policy modeling.
