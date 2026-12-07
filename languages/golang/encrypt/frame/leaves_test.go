package frame

// The leaf types and the LeafSet of these tests. The codec has no leaf types
// of its own, so each caller supplies a LeafSet to the encoder, and a
// Visitor to the decoder. The SDK's are in package encrypt. The three types
// here take the place of a caller's types, with one type for each LeafKind.
type (
	sealed         []byte
	sealedEmptySeq []byte
	sealedEmptyMap []byte
)

func testLeaves() LeafSet {
	return LeafSet{
		Classify: func(v any) (LeafKind, []byte, bool) {
			switch n := v.(type) {
			case sealed:
				return LeafSingle, n, true
			case sealedEmptySeq:
				return LeafEmptySeq, n, true
			case sealedEmptyMap:
				return LeafEmptyMap, n, true
			default:
				return 0, nil, false
			}
		},
	}
}
