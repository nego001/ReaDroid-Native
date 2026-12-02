//! Bounded reconstruction of an owned byte candidate from exact source edits.
//! No format validity, address relocation, signing, file writes or execution.
//! All edit positions are in the original coordinate space. Replacement bytes
//! have no original identity; only retained spans support exact byte mapping.
pub const MAX_SOURCE:usize=16*1024*1024;
pub const MAX_OUTPUT:usize=32*1024*1024;
pub const MAX_EDITS:usize=4096;
pub const MAX_EDIT_BYTES:usize=1024*1024;
pub const MAX_TOTAL_EDIT_BYTES:usize=8*1024*1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Budget,Range,Order,Overlap,Conflict,Overflow,Invariant}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Edit{pub offset:usize,pub expected:Vec<u8>,pub replacement:Vec<u8>}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Origin{Retained{source:usize},Replacement{edit:usize}}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Span{pub output:usize,pub length:usize,pub origin:Origin}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct Change{pub edit:usize,pub source:usize,pub removed:usize,pub output:usize,pub inserted:usize}
#[derive(Debug,PartialEq,Eq)]
pub struct Candidate{bytes:Vec<u8>,spans:Vec<Span>,changes:Vec<Change>,source_len:usize}
impl Candidate{
    pub fn bytes(&self)->&[u8]{&self.bytes}
    pub fn into_bytes(self)->Vec<u8>{self.bytes}
    pub fn spans(&self)->&[Span]{&self.spans}
    pub fn changes(&self)->&[Change]{&self.changes}
    pub fn source_len(&self)->usize{self.source_len}
    /// Exact retained-byte mapping only. Replaced/deleted bytes and EOF
    /// are not mapped. Offsets are not runtime or virtual addresses.
    pub fn source_to_output(&self,offset:usize)->Option<usize>{
        if offset>=self.source_len{return None}
        self.spans.iter().find_map(|s|match s.origin{
            Origin::Retained{source} if offset>=source&&offset-source<s.length=>Some(s.output+offset-source),
            _=>None,
        })
    }
    pub fn output_origin(&self,offset:usize)->Option<Origin>{
        if offset>=self.bytes.len(){return None}
        let i=self.spans.partition_point(|s|s.output<=offset).checked_sub(1)?;
        let s=self.spans[i];let delta=offset-s.output;
        if delta>=s.length{return None}
        Some(match s.origin{Origin::Retained{source}=>Origin::Retained{source:source+delta},Origin::Replacement{edit}=>Origin::Replacement{edit}})
    }
}
fn retained(source:&[u8],start:usize,end:usize,bytes:&mut Vec<u8>,spans:&mut Vec<Span>){
    if end==start{return}
    spans.push(Span{output:bytes.len(),length:end-start,origin:Origin::Retained{source:start}});
    bytes.extend_from_slice(&source[start..end]);
}
/// Strict ascending offsets; overlapping original extents and same-position
/// edits are rejected even when one is empty. Adjacent edits are allowed.
/// All preconditions and logical budgets are checked before allocating output.
pub fn rebuild(source:&[u8],edits:&[Edit],output_limit:usize)->Result<Candidate,Error>{
    if source.len()>MAX_SOURCE||output_limit>MAX_OUTPUT||edits.len()>MAX_EDITS{return Err(Error::Budget)}
    let mut previous=None;
    let mut previous_end=0usize;
    let mut removed=0usize;let mut inserted=0usize;
    for e in edits{
        if e.expected.len()>MAX_EDIT_BYTES||e.replacement.len()>MAX_EDIT_BYTES{return Err(Error::Budget)}
        if previous.is_some_and(|p|e.offset<=p){return Err(Error::Order)}
        if e.offset<previous_end{return Err(Error::Overlap)}
        let end=e.offset.checked_add(e.expected.len()).ok_or(Error::Overflow)?;
        if source.get(e.offset..end).ok_or(Error::Range)?!=e.expected.as_slice(){return Err(Error::Conflict)}
        removed=removed.checked_add(e.expected.len()).ok_or(Error::Overflow)?;
        inserted=inserted.checked_add(e.replacement.len()).ok_or(Error::Overflow)?;
        if removed.checked_add(inserted).ok_or(Error::Overflow)?>MAX_TOTAL_EDIT_BYTES{return Err(Error::Budget)}
        previous=Some(e.offset);previous_end=end;
    }
    let length=source.len().checked_sub(removed).and_then(|n|n.checked_add(inserted)).ok_or(Error::Overflow)?;
    if length>output_limit{return Err(Error::Budget)}
    let mut bytes=Vec::with_capacity(length);
    let mut spans=Vec::with_capacity(edits.len()*2+1);
    let mut changes=Vec::with_capacity(edits.len());
    let mut cursor=0usize;
    for (i,e) in edits.iter().enumerate(){
        if e.expected==e.replacement{continue}
        retained(source,cursor,e.offset,&mut bytes,&mut spans);
        let output=bytes.len();
        changes.push(Change{edit:i,source:e.offset,removed:e.expected.len(),output,inserted:e.replacement.len()});
        if !e.replacement.is_empty(){
            spans.push(Span{output,length:e.replacement.len(),origin:Origin::Replacement{edit:i}});
            bytes.extend_from_slice(&e.replacement);
        }
        cursor=e.offset+e.expected.len();
    }
    retained(source,cursor,source.len(),&mut bytes,&mut spans);
    if bytes.len()!=length{return Err(Error::Invariant)}
    Ok(Candidate{bytes,spans,changes,source_len:source.len()})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn e(offset:usize,a:&[u8],b:&[u8])->Edit{Edit{offset,expected:a.to_vec(),replacement:b.to_vec()}}
    #[test]fn grow_shrink_and_original_identity(){
        let source=b"abcdefgh";
        let c=rebuild(source,&[e(1,b"bc",b"1234"),e(5,b"fg",b"X")],64).unwrap();
        assert_eq!(c.bytes(),b"a1234deXh");assert_eq!(source,b"abcdefgh");
        assert_eq!(c.source_to_output(3),Some(5));assert_eq!(c.source_to_output(7),Some(8));
        assert_eq!(c.source_to_output(1),None);assert_eq!(c.source_to_output(5),None);
        assert_eq!(c.output_origin(2),Some(Origin::Replacement{edit:0}));
        assert_eq!(c.output_origin(8),Some(Origin::Retained{source:7}));
    }
    #[test]fn insertion_at_start_and_end_and_delete(){
        let c=rebuild(b"abc",&[e(0,b"",b"<"),e(1,b"b",b""),e(3,b"",b">")],32).unwrap();
        assert_eq!(c.bytes(),b"<ac>");assert_eq!(c.source_to_output(0),Some(1));assert_eq!(c.source_to_output(2),Some(2));
        assert_eq!(c.changes()[1],Change{edit:1,source:1,removed:1,output:2,inserted:0});
    }
    #[test]fn adjacent_edits_and_equal_size_are_not_retained(){
        let c=rebuild(b"abcd",&[e(0,b"ab",b"AB"),e(2,b"cd",b"CD")],4).unwrap();
        assert_eq!(c.bytes(),b"ABCD");assert_eq!(c.source_to_output(0),None);
        assert_eq!(c.output_origin(2),Some(Origin::Replacement{edit:1}));
    }
    #[test]fn rejects_order_overlap_and_ambiguous_insertions(){
        assert_eq!(rebuild(b"abcd",&[e(2,b"c",b"x"),e(1,b"b",b"y")],16),Err(Error::Order));
        assert_eq!(rebuild(b"abcd",&[e(0,b"abc",b"x"),e(2,b"c",b"y")],16),Err(Error::Overlap));
        assert_eq!(rebuild(b"abcd",&[e(0,b"",b"x"),e(0,b"a",b"y")],16),Err(Error::Order));
    }
    #[test]fn rejects_stale_bytes_and_outside_source(){
        assert_eq!(rebuild(b"abc",&[e(1,b"x",b"y")],16),Err(Error::Conflict));
        assert_eq!(rebuild(b"abc",&[e(4,b"",b"y")],16),Err(Error::Range));
        assert_eq!(rebuild(b"abc",&[e(usize::MAX,b"x",b"y")],16),Err(Error::Overflow));
    }
    #[test]fn rejects_limits_before_output(){
        assert_eq!(rebuild(b"abc",&[e(1,b"b",b"123")],4),Err(Error::Budget));
        assert_eq!(rebuild(b"abc",&[],MAX_OUTPUT+1),Err(Error::Budget));
        let many=vec![e(0,b"",b"");MAX_EDITS+1];assert_eq!(rebuild(b"abc",&many,16),Err(Error::Budget));
        let huge=e(0,b"",&vec![0;MAX_EDIT_BYTES+1]);assert_eq!(rebuild(b"abc",&[huge],MAX_OUTPUT),Err(Error::Budget));
    }
    #[test]fn noop_is_one_exact_retained_span(){
        let c=rebuild(b"abc",&[e(1,b"b",b"b")],3).unwrap();
        assert_eq!(c.bytes(),b"abc");assert!(c.changes().is_empty());
        assert_eq!(c.spans(),&[Span{output:0,length:3,origin:Origin::Retained{source:0}}]);
        assert_eq!(c.source_to_output(3),None);assert_eq!(c.output_origin(3),None);
    }
    #[test]fn empty_source_and_entire_deletion(){
        let a=rebuild(b"",&[e(0,b"",b"abc")],3).unwrap();assert_eq!(a.bytes(),b"abc");
        let b=rebuild(b"abc",&[e(0,b"abc",b"")],0).unwrap();assert!(b.bytes().is_empty());assert!(b.spans().is_empty());
        assert_eq!(b.source_to_output(0),None);
    }
    #[test]fn provenance_covers_every_output_byte(){
        let original=b"0123456789";let edits=[e(1,b"1",b"abcd"),e(4,b"456",b""),e(9,b"9",b"xyz")];
        let c=rebuild(original,&edits,64).unwrap();let mut cursor=0;
        for s in c.spans(){assert_eq!(s.output,cursor);assert!(s.length>0);cursor+=s.length;}
        assert_eq!(cursor,c.bytes().len());
        for i in 0..cursor{match c.output_origin(i).unwrap(){
            Origin::Retained{source}=>{assert_eq!(c.bytes()[i],original[source]);assert_eq!(c.source_to_output(source),Some(i));}
            Origin::Replacement{edit}=>{let ch=c.changes().iter().find(|x|x.edit==edit).unwrap();assert_eq!(c.bytes()[i],edits[edit].replacement[i-ch.output]);}
        }}
    }
}
