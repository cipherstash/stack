package encrypt

import (
	"context"
	"fmt"

	"github.com/cipherstash/vitaminc/bindings/go/vcffi"

	"github.com/cipherstash/stack/languages/golang/internal/guest"
	"github.com/cipherstash/stack/languages/golang/internal/record"
)

// SealTree is Seal up to the guest's answer: the encrypted rows as the
// transport bytes of one ciphertext tree, not decoded. A spike, for the
// test of package transcode's deserializer.
func (cph *Cipher) SealTree(ctx context.Context, plan *record.Plan, rows []record.Source) ([]byte, error) {
	p, err := cph.plan(plan)
	if err != nil {
		return nil, err
	}
	source := make([]any, len(rows))
	for i, row := range rows {
		if source[i], err = sourceRow(p, row); err != nil {
			return nil, fmt.Errorf("%w: row %d: %w", ErrEncoding, i, err)
		}
	}
	encodedSource, err := vcffi.Marshal(source)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	defer wipe(encodedSource)
	encodedPlan, err := vcffi.Marshal(p.Wire())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	opts, err := cph.dataKeyCall().marshal()
	if err != nil {
		return nil, err
	}
	return cph.client.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.encryptRecord, buf(encodedSource), buf(encodedPlan), buf(opts))
	})
}

// SealWire is SealTree for a plan already in its wire form, and rows
// already in theirs. The spike uses it to send match options, which
// record.Plan cannot carry.
func (cph *Cipher) SealWire(ctx context.Context, wire any, source []any) ([]byte, error) {
	encodedSource, err := vcffi.Marshal(source)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	defer wipe(encodedSource)
	encodedPlan, err := vcffi.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	opts, err := cph.dataKeyCall().marshal()
	if err != nil {
		return nil, err
	}
	return cph.client.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.encryptRecord, buf(encodedSource), buf(encodedPlan), buf(opts))
	})
}

// QueryTermWire is QueryTerm for a plan already in its wire form.
func (cph *Cipher) QueryTermWire(ctx context.Context, wire any, field, operator string, input any) (QueryTerm, error) {
	encodedInput, err := vcffi.Marshal(input)
	if err != nil {
		return QueryTerm{}, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	defer wipe(encodedInput)
	encodedPlan, err := vcffi.Marshal(wire)
	if err != nil {
		return QueryTerm{}, fmt.Errorf("%w: %v", ErrEncoding, err)
	}
	opts, err := cph.termCall().marshal()
	if err != nil {
		return QueryTerm{}, err
	}
	out, err := cph.client.callKMS(ctx, func(ctx context.Context, inst *instance) ([]byte, error) {
		return inst.call(ctx, inst.queryTerm, buf(encodedInput), buf(encodedPlan), buf([]byte(field)), buf([]byte(operator)), buf(opts))
	})
	if err != nil {
		return QueryTerm{}, err
	}
	decoded, err := guest.DecodeAnswer("se_query_term", out)
	if err != nil {
		return QueryTerm{}, err
	}
	return parseQueryTerm(decoded)
}
