- 공통 로직은 primitives, proof 로.
- entity 에 따라 crate 분리. User, Validator, Builder
- User 는 feature gate 로 real proof, mock proof, plain.
- Validator 는 feature gate 로 Aggregator 역할을 할 지 말지.

- chain 으로, chain 데이터 연결. entity 들은 chain 으로부터 데이터를 받아옴. (trait 기반)
- chain 은 실제 reth 노드를 실행시키고, reth-db 를 통해 실제 블록체인 데이터를 전달.