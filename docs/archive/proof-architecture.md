# GhostPool Proof Architecture

This document describes the zero-knowledge proof system used in GhostPool for transaction validation without revealing transaction contents.

## Overview

GhostPool uses a modular ZKP architecture with three key concepts:

1. **Chips**: Independent circuit modules that each handle a specific computation
2. **LogUp Bus**: A cross-chip communication mechanism ensuring data consistency
3. **Recursive Aggregation**: Combining multiple proofs into a single succinct proof

### Transaction Types

GhostPool handles two types of transactions:

| Type | Description | `requirements` field | Pool destination |
|------|-------------|---------------------|------------------|
| **Root Transaction** | Independent, no dependencies | `[]` (empty) | Directly to VerifiedPool |
| **Dependent Transaction** | Requires provisions from other transactions | `[dep1, dep2, ...]` | OrphanPool → VerifiedPool (when satisfied) |

Both types use the **same proof circuit** - the difference is only in whether `requirements` is empty or not.

### Complete System Architecture

```mermaid
flowchart LR
    %% 스타일 정의
    classDef userStyle fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    classDef proofStyle fill:#FFF3E0,stroke:#E65100,stroke-width:2px,color:#BF360C
    classDef poolStyle fill:#F3E5F5,stroke:#4A148C,stroke-width:2px,color:#4A148C
    classDef aggStyle fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    classDef outStyle fill:#ECEFF1,stroke:#37474F,stroke-width:2px,color:#263238
    classDef busStyle fill:#FFFFFF,stroke:#9E9E9E,stroke-dasharray: 5 5

    %% Users 영역
    subgraph Users["[1] Users (Client-Side)"]
        U1["User 1"]
        U2["User 2"]
        U3["User 3"]
    end
    class Users userStyle

    %% Proof Generation 영역
    subgraph ProofGen["[2] Leaf Proof Generation"]
        direction TB
        subgraph Witness["LeafWitness"]
            W_ROOT["Root TX:<br/>requirements = []"]
            W_DEP["Dependent TX:<br/>requirements = [X, Y]"]
        end

        subgraph Chips["Chips (Independent Traces)"]
            KC["KeccakChip"]
            EC["EcdsaChip"]
            DC["DependencyChip"]
        end

        subgraph Bus["LogUp Bus"]
            B1["HASH_BUS"]
            B2["ECDSA_BUS"]
            B3["DEP_PROV"]
            B4["DEP_REQ"]
            B5["NULLIFIER"]
        end

        LP["<b>LeafProof</b>"]
    end
    class ProofGen proofStyle
    class Bus busStyle

    %% GhostPool 영역
    subgraph Pool["[3] GhostPool (Node-Side)"]
        direction TB
        VL["verify_leaf()"]
        
        subgraph Pools["Transaction Pools"]
            VP["VerifiedPool<br/>(Ready)"]
            OP["OrphanPool<br/>(Waiting)"]
        end

        subgraph DepTracker["DependencyTracker"]
            DT_PROV["Provisions Registry"]
            DT_REQ["Requirements Registry"]
            DT_LOGUP["LogUp Balance Check"]
        end
    end
    class Pool poolStyle

    %% Aggregator 영역
    subgraph Aggregator["[4] Aggregator Worker"]
        direction TB
        subgraph AggProcess["Recursive Aggregation"]
            AGG_L1["Level 1: Pair-wise"]
            AGG_L2["Level 2: Intermediate"]
            AGG_LN["Level N: Final"]
        end
        FINAL["<b>AggregateProof</b>"]
    end
    class Aggregator aggStyle

    %% Output 영역
    subgraph Output["[5] Final Output"]
        PUB["<b>Public Data</b><br/>Merkle Root, Nullifiers,<br/>Aggregated Deps"]
        PRIV["<i>Private (Hidden)</i><br/>TX contents, Senders,<br/>Internal values"]
    end
    class Output outStyle

    %% --- 연결 관계 (Flow) ---

    %% User to Proof Gen
    U1 & U3 --> W_ROOT
    U2 --> W_DEP

    %% Internal Proof Gen
    W_ROOT & W_DEP --> Chips
    KC --> B1 --> EC --> B2
    DC --> B3 & B4 & B5
    Chips --> LP
    Bus -.->|"balance check"| LP

    %% Proof Gen to Pool
    LP --> VL

    %% Internal Pool logic
    VL -->|"Root"| VP
    VL -->|"Dependent"| OP
    VP --> DT_PROV
    OP --> DT_REQ
    DT_PROV <--> DT_LOGUP
    DT_REQ <--> DT_LOGUP
    DT_LOGUP -->|"satisfied"| VP

    %% Aggregation
    VP --> AGG_L1 --> AGG_L2 --> AGG_LN --> FINAL

    %% Final Output
    FINAL --> PUB
    FINAL -.->|"ZK-Privacy"| PRIV
```

### Root vs Dependent Transaction Flow

```mermaid
flowchart LR
    subgraph RootFlow["Root Transaction Flow"]
        R_TX["TX + LeafProof<br/>requirements = []"]
        R_VER["Verify Proof"]
        R_VP["VerifiedPool"]
        R_AGG["Aggregation"]

        R_TX --> R_VER
        R_VER -->|"valid"| R_VP
        R_VP --> R_AGG
    end

    subgraph DepFlow["Dependent Transaction Flow"]
        D_TX["TX + LeafProof<br/>requirements = [X]"]
        D_VER["Verify Proof"]
        D_OP["OrphanPool<br/>(waiting)"]
        D_WAIT["Wait for<br/>provision X"]
        D_VP["VerifiedPool"]
        D_AGG["Aggregation"]

        D_TX --> D_VER
        D_VER -->|"valid but<br/>unsatisfied deps"| D_OP
        D_OP --> D_WAIT
        D_WAIT -->|"X provided<br/>by another TX"| D_VP
        D_VP --> D_AGG
    end
```

### Key Points

1. **Same Circuit, Different Data**: Root and dependent transactions use identical proof circuits
2. **Client-Side Proving**: Users generate their own LeafProofs before submission
3. **Node-Side Verification**: Pool nodes only verify proofs, not generate them
4. **Cross-Transaction Dependencies**: LogUp bus ensures provisions match requirements across transactions
5. **Privacy Preserved**: Actual dependency values are hidden; only commitments are public

## Chips

A **Chip** is an independent circuit module that generates its own execution trace. Each chip is responsible for proving a specific type of computation.

### What is a Trace?

A trace is a table where:
- Each **column** represents a variable in the computation
- Each **row** represents one step of the computation
- The prover must demonstrate that each row satisfies certain **constraints** (AIR - Algebraic Intermediate Representation)

```
┌─────────────────────────────────────────────────────────────────┐
│                    Example: KeccakChip Trace                    │
├─────────────────────────────────────────────────────────────────┤
│  col[0]    col[1]    col[2]   ...   col[199]                    │
├─────────────────────────────────────────────────────────────────┤
│  Row 0:  input bytes, initial state                             │
│  Row 1:  round 1 intermediate values                            │
│  Row 2:  round 2 intermediate values                            │
│  ...                                                            │
│  Row N:  final hash output                                      │
└─────────────────────────────────────────────────────────────────┘
```

### GhostPool Chips

| Chip | Purpose | Trace Width | Output |
|------|---------|-------------|--------|
| **KeccakChip** | Hash computation verification | ~200 columns | `tx_hash` |
| **EcdsaChip** | Signature verification | ~128 columns | `signature_valid` |
| **DependencyChip** | Hidden dependency tracking | ~32 columns | `provisions`, `requirements`, `nullifier` |

```mermaid
flowchart LR
    subgraph KeccakChip
        K_IN["Input: tx_data"]
        K_TR["Trace Generation"]
        K_OUT["Output: tx_hash H"]
        K_IN --> K_TR --> K_OUT
    end

    subgraph EcdsaChip
        E_IN["Input: sig, pubkey, H"]
        E_TR["Trace Generation"]
        E_OUT["Output: valid/invalid"]
        E_IN --> E_TR --> E_OUT
    end

    subgraph DependencyChip
        D_IN["Input: deps, nullifier"]
        D_TR["Trace Generation"]
        D_OUT["Output: commitments"]
        D_IN --> D_TR --> D_OUT
    end
```

### Why Chips?

1. **Modularity**: Each chip can be developed and tested independently
2. **Reusability**: The same KeccakChip can be used in different proof systems
3. **Parallelization**: Traces can be generated in parallel
4. **Specialization**: Each chip's constraints are optimized for its specific computation

## LogUp Bus

The **LogUp Bus** is a mechanism for verifying data consistency across independent chips without direct communication.

### The Problem

Each chip generates its own trace independently. How do we ensure that:
- The hash `H` computed by KeccakChip is the same `H` used by EcdsaChip?
- A dependency provision in one transaction matches a requirement in another?

### The Solution: Send/Receive with Accumulator

The LogUp protocol uses a mathematical accumulator based on the sum of inverses:

```mermaid
flowchart TB
    subgraph Sender["Sending Chip"]
        S["KeccakChip<br/>computes H"]
        S_OP["send(H) to HASH_BUS"]
    end

    subgraph Bus["HASH_BUS Accumulator"]
        ACC["accumulator += 1/(α - H)"]
        BAL["Balance Check:<br/>Σ sends = Σ receives"]
    end

    subgraph Receiver["Receiving Chip"]
        R["EcdsaChip<br/>uses H"]
        R_OP["receive(H) from HASH_BUS"]
    end

    S --> S_OP
    S_OP -->|"+1/(α-H)"| ACC
    R_OP -->|"-1/(α-H)"| ACC
    R --> R_OP
    ACC --> BAL
```

### Mathematical Principle

For a random challenge value `α`:

- **send(m)**: Add `+1/(α - m)` to the accumulator
- **receive(m)**: Add `-1/(α - m)` to the accumulator

**Balance Condition**: The final accumulator must equal zero.

```
Example:
  KeccakChip sends H:     accumulator = +1/(α - H)
  EcdsaChip receives H:   accumulator = +1/(α - H) - 1/(α - H) = 0 ✓

Tampered Example:
  KeccakChip sends H:     accumulator = +1/(α - H)
  EcdsaChip receives H':  accumulator = +1/(α - H) - 1/(α - H') ≠ 0 ✗
```

### N:M Relationships

LogUp supports many-to-many relationships. The same value can be sent once and received multiple times, as long as the counts balance:

```mermaid
flowchart LR
    subgraph Senders
        S1["Chip A<br/>send(X)"]
        S2["Chip A<br/>send(X)"]
    end

    subgraph Bus["BUS"]
        B["Accumulator<br/>+2/(α-X)"]
    end

    subgraph Receivers
        R1["Chip B<br/>receive(X)"]
        R2["Chip C<br/>receive(X)"]
    end

    S1 -->|"+1/(α-X)"| B
    S2 -->|"+1/(α-X)"| B
    B -->|"-1/(α-X)"| R1
    B -->|"-1/(α-X)"| R2
```

### GhostPool Bus Types

| Bus ID | Purpose | Sender | Receiver |
|--------|---------|--------|----------|
| `HASH_BUS` | Transaction hash | KeccakChip | EcdsaChip |
| `ECDSA_BUS` | Signature result | EcdsaChip | DependencyChip |
| `DEP_PROVISION` | Dependency provisions | DependencyChip (provider) | Pool verification |
| `DEP_REQUIREMENT` | Dependency requirements | DependencyChip (consumer) | Pool verification |
| `NULLIFIER` | Double-spend prevention | DependencyChip | Pool verification |

## Leaf Proof

A **Leaf Proof** proves the validity of a single transaction without revealing its contents.

### LeafWitness (Private Input)

```rust
struct LeafWitness {
    tx_hash: B256,           // Transaction hash
    signature: Bytes,        // ECDSA signature
    sender: Address,         // Sender address
    nonce: u64,              // Account nonce
    balance: U256,           // Account balance
    provisions: Vec<B256>,   // What this tx provides
    requirements: Vec<B256>, // What this tx requires
    nullifier: B256,         // Unique nullifier
}
```

### LeafPublicInputs (Public Output)

```rust
struct LeafPublicInputs {
    tx_hash: B256,           // Can be hidden with commitment
    nullifier: B256,         // For double-spend prevention
    provisions: Vec<B256>,   // Hidden dependency commitments
    requirements: Vec<B256>, // Hidden dependency commitments
}
```

### Leaf Proof Generation Flow

```mermaid
sequenceDiagram
    participant User
    participant Backend
    participant Keccak as KeccakChip
    participant Ecdsa as EcdsaChip
    participant Dep as DependencyChip
    participant Bus as LogUp Bus

    User->>Backend: LeafWitness

    par Parallel Trace Generation
        Backend->>Keccak: Generate trace
        Keccak->>Bus: send(tx_hash)

        Backend->>Ecdsa: Generate trace
        Bus->>Ecdsa: receive(tx_hash)
        Ecdsa->>Bus: send(sig_valid)

        Backend->>Dep: Generate trace
        Dep->>Bus: send(provisions)
        Dep->>Bus: send(requirements)
        Dep->>Bus: send(nullifier)
    end

    Bus->>Bus: Verify all buses balanced
    Backend->>Backend: Combine traces + constraints
    Backend->>User: LeafProof
```

## Recursive Aggregation

**Recursive Aggregation** combines multiple leaf proofs into a single succinct proof.

### Why Aggregate?

1. **Constant verification cost**: Verifying 1000 transactions costs the same as verifying 1
2. **Batch processing**: Proofs can be batched for efficiency
3. **Privacy**: Individual transaction details are hidden in the aggregate

### Aggregation Structure

```mermaid
flowchart TB
    subgraph Level0["Level 0: Leaf Proofs"]
        L1["LeafProof 1"]
        L2["LeafProof 2"]
        L3["LeafProof 3"]
        L4["LeafProof 4"]
        L5["LeafProof 5"]
        L6["LeafProof 6"]
        L7["LeafProof 7"]
        L8["LeafProof 8"]
    end

    subgraph Level1["Level 1: First Aggregation"]
        A1["AggProof(1,2)"]
        A2["AggProof(3,4)"]
        A3["AggProof(5,6)"]
        A4["AggProof(7,8)"]
    end

    subgraph Level2["Level 2: Second Aggregation"]
        B1["AggProof(1-4)"]
        B2["AggProof(5-8)"]
    end

    subgraph Level3["Level 3: Final"]
        F["Final AggregateProof"]
    end

    L1 --> A1
    L2 --> A1
    L3 --> A2
    L4 --> A2
    L5 --> A3
    L6 --> A3
    L7 --> A4
    L8 --> A4

    A1 --> B1
    A2 --> B1
    A3 --> B2
    A4 --> B2

    B1 --> F
    B2 --> F
```

### AggregateProof Contents

```rust
struct AggregateProof {
    backend_id: &'static str,    // "plonky3", "stub", etc.
    version: u8,                 // Protocol version
    proof_data: Vec<u8>,         // Serialized proof
    num_transactions: usize,     // Number of included transactions
    tx_merkle_root: B256,        // Merkle root of all tx hashes
    aggregate_provisions: Vec<B256>,    // Combined provisions
    aggregate_requirements: Vec<B256>,  // Combined requirements
    nullifiers: Vec<B256>,       // All nullifiers
}
```

### Merkle Root Computation

The `tx_merkle_root` provides a succinct commitment to all included transactions:

```mermaid
flowchart TB
    subgraph Leaves["Transaction Hashes"]
        H1["H1"]
        H2["H2"]
        H3["H3"]
        H4["H4"]
    end

    subgraph Internal["Internal Nodes"]
        I1["hash(H1, H2)"]
        I2["hash(H3, H4)"]
    end

    subgraph Root["Merkle Root"]
        R["hash(I1, I2)"]
    end

    H1 --> I1
    H2 --> I1
    H3 --> I2
    H4 --> I2
    I1 --> R
    I2 --> R
```

## Complete System Flow

```mermaid
flowchart TB
    subgraph Users["Users"]
        U1["User 1"]
        U2["User 2"]
        U3["User N"]
    end

    subgraph Submission["Transaction Submission"]
        TX1["TX + LeafProof"]
        TX2["TX + LeafProof"]
        TX3["TX + LeafProof"]
    end

    subgraph Pool["GhostPool"]
        VP["VerifiedPool<br/>(valid proofs)"]
        OP["OrphanPool<br/>(pending deps)"]
        DT["DependencyTracker<br/>(LogUp verification)"]
    end

    subgraph Aggregator["Aggregator Worker"]
        AGG["Recursive<br/>Aggregation"]
        FINAL["AggregateProof"]
    end

    subgraph Output["Output"]
        PUB["Public:<br/>- Merkle Root<br/>- Nullifiers"]
        PRIV["Private:<br/>- TX Contents<br/>- Addresses"]
    end

    U1 --> TX1
    U2 --> TX2
    U3 --> TX3

    TX1 --> VP
    TX2 --> VP
    TX3 --> OP

    VP <--> DT
    OP <--> DT

    VP --> AGG
    AGG --> FINAL

    FINAL --> PUB
    FINAL -.->|"hidden"| PRIV
```

## Backend Abstraction

GhostPool supports multiple ZKP backends through a unified interface:

```rust
#[async_trait]
pub trait Backend: Debug + Send + Sync {
    type Field: FieldElement;
    type Config: BackendConfig;

    // Leaf proof operations
    async fn prove_leaf(&self, witness: &LeafWitness) -> Result<LeafProof>;
    async fn verify_leaf(&self, proof: &LeafProof, inputs: &LeafPublicInputs) -> Result<bool>;

    // Aggregation operations
    async fn aggregate(&self, txs: &[GhostTransaction], proofs: &[LeafProof]) -> Result<AggregateProof>;
    async fn verify_aggregate(&self, proof: &AggregateProof, inputs: &AggregatePublicInputs) -> Result<bool>;

    // Bus accumulator for cross-chip verification
    fn create_bus_accumulator(&self) -> Self::BusAccumulator;
}
```

### Supported Backends

| Backend | Field | Use Case |
|---------|-------|----------|
| `StubBackend` | 64-bit | Testing and development |
| `Plonky3Backend` | Goldilocks (64-bit) | Production |

## Security Properties

### What the Proof Guarantees

1. **Transaction Validity**: The transaction is properly formatted and signed
2. **Balance Sufficiency**: The sender has sufficient balance (proven via state inclusion)
3. **Nonce Correctness**: The nonce matches the expected value
4. **Dependency Consistency**: All provisions and requirements are properly committed
5. **No Double-Spend**: The nullifier is unique and not previously used

### What Remains Private

1. **Transaction Contents**: Recipient, amount, calldata
2. **Sender Identity**: Address is not revealed (only commitment)
3. **Dependency Details**: Actual dependency values are hidden behind commitments

### Cryptographic Assumptions

- **STARK Security**: Based on collision-resistant hash functions
- **LogUp Soundness**: Random challenge provides overwhelming probability of detecting cheating
- **Recursive Composition**: Each level of aggregation maintains soundness
