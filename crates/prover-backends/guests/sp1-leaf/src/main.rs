//! SP1 leaf-statement guest program.

fn main() {
    let input = sp1_zkvm::io::read_vec();
    let journal = ghostpool_sp1_leaf_guest::run_sp1_leaf_guest(&input)
        .expect("GhostPool SP1 leaf statement failed");
    sp1_zkvm::io::commit_slice(&journal);
}
