//! How a [`Tree`] is read: each variant as the typed shape it stands for.
//!
//! A typed [`UnderContext`](super::UnderContext) adds its context in the
//! type of the context, one [`NestedContext`](super::NestedContext) for
//! each. The depth of a tree is known only when the code runs, so that
//! would give a type of no end. So a tree adds the context of each
//! [`Tree::UnderContext`] to a chain of [`Link`]s, built on the way down.
//! The context of the typed shapes above the tree comes first.
//!
//! So a visitor is given the same calls from a tree as from a typed output
//! of the same shape.

use super::{EnclosingContext, NoContext, ReadInContext};
use crate::output::{
    EntryVisitor, IntoLeaf, LabelList, MapReader, OutputVisitor, Path, Reader, SequenceReader,
    TermList, Tree, Visitor,
};

/// The context of one [`Tree::UnderContext`] of a tree: its path and its
/// labels, and the enclosing `Tree::UnderContext`, if any.
struct Link<'a, LABELS> {
    path: &'a Path,
    labels: &'a LABELS,
    enclosing: Option<&'a Link<'a, LABELS>>,
}

impl<LABELS> Link<'_, LABELS>
where
    LABELS: LabelList,
{
    /// The visitor, given the labels of each `Tree::UnderContext` down to
    /// this one, outermost first.
    fn read_labels<LEAF, VISITOR>(&self, visitor: VISITOR) -> Result<VISITOR, VISITOR::Error>
    where
        VISITOR: OutputVisitor<LEAF>,
    {
        let visitor = match self.enclosing {
            Some(enclosing) => enclosing.read_labels(visitor)?,
            None => visitor,
        };
        self.labels.read_labels(visitor)
    }

    /// The path of each `Tree::UnderContext` down to this one, outermost
    /// first, then `own`.
    fn full_path(&self, own: Path) -> Path {
        let mut segments = self.path.segments().to_vec();
        segments.extend(own.into_segments());
        let path = Path::from_segments(segments);
        match self.enclosing {
            Some(enclosing) => enclosing.full_path(path),
            None => path,
        }
    }
}

/// The context of a shape inside a tree: the context of the typed shapes
/// above the tree, then each `Tree::UnderContext` of the tree.
struct TreeContext<'a, CONTEXT, LABELS> {
    above: CONTEXT,
    link: Option<&'a Link<'a, LABELS>>,
}

impl<CONTEXT, LABELS> Clone for TreeContext<'_, CONTEXT, LABELS>
where
    CONTEXT: Copy,
{
    fn clone(&self) -> Self {
        *self
    }
}

impl<CONTEXT, LABELS> Copy for TreeContext<'_, CONTEXT, LABELS> where CONTEXT: Copy {}

impl<CONTEXT, LABELS> EnclosingContext for TreeContext<'_, CONTEXT, LABELS>
where
    CONTEXT: EnclosingContext,
    LABELS: LabelList,
{
    fn read_labels<LEAF, VISITOR>(self, visitor: VISITOR) -> Result<VISITOR, VISITOR::Error>
    where
        VISITOR: OutputVisitor<LEAF>,
    {
        let visitor = self.above.read_labels(visitor)?;
        match self.link {
            Some(link) => link.read_labels(visitor),
            None => Ok(visitor),
        }
    }

    fn full_path(self, own: Path) -> Path {
        let own = match self.link {
            Some(link) => link.full_path(own),
            None => own,
        };
        self.above.full_path(own)
    }
}

impl<CIPHERTEXT, TERMS, LABELS> Tree<CIPHERTEXT, TERMS, LABELS>
where
    CIPHERTEXT: IntoLeaf,
    TERMS: TermList,
    LABELS: LabelList,
{
    /// Reads this tree in `context`. The type of the context is the same
    /// at every depth of the tree.
    fn read_in_tree<CONTEXT, VISITOR>(
        self,
        context: TreeContext<'_, CONTEXT, LABELS>,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error>
    where
        CONTEXT: EnclosingContext,
        VISITOR: Visitor<CIPHERTEXT::Leaf>,
    {
        match self {
            Self::Value(value) => value.read_in_context(context, visitor),
            Self::Sequence(elements) => visitor.sequence(InTree(context, elements.into_iter())),
            Self::Map(entries) => visitor.map(InTree(context, entries)),
            Self::UnderContext(under) => {
                let (path, labels, inner) = under.into_parts();
                let link = Link {
                    path: &path,
                    labels: &labels,
                    enclosing: context.link,
                };
                let context = TreeContext {
                    above: context.above,
                    link: Some(&link),
                };
                inner.read_in_tree(context, visitor)
            }
            Self::Passthrough(frame) => visitor.passthrough(frame),
        }
    }
}

/// A shape of a tree, with the context that it is read in.
struct InTree<'a, CONTEXT, LABELS, SHAPE>(TreeContext<'a, CONTEXT, LABELS>, SHAPE);

impl<CIPHERTEXT, TERMS, LABELS, CONTEXT> Reader<CIPHERTEXT::Leaf>
    for InTree<'_, CONTEXT, LABELS, Tree<CIPHERTEXT, TERMS, LABELS>>
where
    CIPHERTEXT: IntoLeaf,
    TERMS: TermList,
    LABELS: LabelList,
    CONTEXT: EnclosingContext,
{
    fn read<VISITOR>(self, visitor: VISITOR) -> Result<VISITOR::Value, VISITOR::Error>
    where
        VISITOR: Visitor<CIPHERTEXT::Leaf>,
    {
        let InTree(context, tree) = self;
        tree.read_in_tree(context, visitor)
    }
}

/// The elements of a [`Tree::Sequence`], each read in the context of the
/// sequence.
impl<'a, CIPHERTEXT, TERMS, LABELS, CONTEXT> SequenceReader<CIPHERTEXT::Leaf>
    for InTree<'a, CONTEXT, LABELS, std::vec::IntoIter<Tree<CIPHERTEXT, TERMS, LABELS>>>
where
    CIPHERTEXT: IntoLeaf,
    TERMS: TermList,
    LABELS: LabelList,
    CONTEXT: EnclosingContext,
{
    type Item = InTree<'a, CONTEXT, LABELS, Tree<CIPHERTEXT, TERMS, LABELS>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.1.next().map(|element| InTree(self.0, element))
    }
}

/// The entries of a [`Tree::Map`], each read in the context of the map.
impl<CIPHERTEXT, TERMS, LABELS, CONTEXT> MapReader<CIPHERTEXT::Leaf>
    for InTree<'_, CONTEXT, LABELS, Vec<(String, Tree<CIPHERTEXT, TERMS, LABELS>)>>
where
    CIPHERTEXT: IntoLeaf,
    TERMS: TermList,
    LABELS: LabelList,
    CONTEXT: EnclosingContext,
{
    fn read_entries<VISITOR>(self, visitor: VISITOR) -> Result<VISITOR, VISITOR::Error>
    where
        VISITOR: EntryVisitor<CIPHERTEXT::Leaf>,
    {
        let InTree(context, entries) = self;
        entries
            .into_iter()
            .try_fold(visitor, |visitor, (key, field)| {
                visitor.entry(&key, InTree(context, field))
            })
    }
}

/// A tree inside a typed shape, such as a `Vec` of trees, is read under
/// the context of the typed shapes above it.
impl<CIPHERTEXT, TERMS, LABELS> ReadInContext<CIPHERTEXT::Leaf> for Tree<CIPHERTEXT, TERMS, LABELS>
where
    CIPHERTEXT: IntoLeaf,
    TERMS: TermList,
    LABELS: LabelList,
{
    fn read_in_context<CONTEXT, VISITOR>(
        self,
        context: CONTEXT,
        visitor: VISITOR,
    ) -> Result<VISITOR::Value, VISITOR::Error>
    where
        CONTEXT: EnclosingContext,
        VISITOR: Visitor<CIPHERTEXT::Leaf>,
    {
        let context = TreeContext {
            above: context,
            link: None,
        };
        self.read_in_tree(context, visitor)
    }
}

impl<CIPHERTEXT, TERMS, LABELS> Reader<CIPHERTEXT::Leaf> for Tree<CIPHERTEXT, TERMS, LABELS>
where
    CIPHERTEXT: IntoLeaf,
    TERMS: TermList,
    LABELS: LabelList,
{
    fn read<VISITOR>(self, visitor: VISITOR) -> Result<VISITOR::Value, VISITOR::Error>
    where
        VISITOR: Visitor<CIPHERTEXT::Leaf>,
    {
        self.read_in_context(NoContext, visitor)
    }
}
