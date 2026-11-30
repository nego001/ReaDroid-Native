//! Immutable bidirectional index over one bounded cross-reference analysis.
//! Stable IDs are positions in original source order. Only explicit absolute
//! candidate addresses participate in incoming address queries.
use crate::{cross_reference as x,instruction_route as route,x86_decode::Segment};
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Query{SourceAddress(u64),SourceRow(usize),TargetAddress(u64),SegmentOffset{segment:Segment,offset:u64},Indirect,Overflow}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Analysis(x::Error),InvalidPage}
pub const MAX_PAGE:usize=128;
#[derive(Debug,PartialEq,Eq)]
pub struct Match{pub id:usize,pub reference:x::Reference}
#[derive(Debug,PartialEq,Eq)]
pub struct Page{pub total:usize,pub next:Option<usize>,pub matches:Vec<Match>}
#[derive(Debug,PartialEq,Eq)]
pub struct Index{
    analysis:x::Analysis,
    by_address:Vec<(u64,usize)>,
    by_segment:Vec<(u8,u64,usize)>,
    indirect:Vec<usize>,overflow:Vec<usize>,
}
fn segment(s:Segment)->u8{match s{Segment::Es=>1,Segment::Cs=>2,Segment::Ss=>3,Segment::Ds=>4,Segment::Fs=>5,Segment::Gs=>6}}
impl Index{
    pub fn open(architecture:route::Architecture,pc:u64,input:&[u8])->Result<Self,Error>{
        let analysis=x::analyze(architecture,pc,input).map_err(Error::Analysis)?;
        let mut by_address=Vec::new();let mut by_segment=Vec::new();
        let mut indirect=Vec::new();let mut overflow=Vec::new();
        for (i,r) in analysis.references.iter().enumerate(){
            match r.target{
                x::Target::Address(a)=>by_address.push((a,i)),
                x::Target::SegmentRelative{segment:s,offset}=>by_segment.push((segment(s),offset,i)),
                x::Target::Indirect=>indirect.push(i),
                x::Target::Overflow=>overflow.push(i),
            }
        }
        by_address.sort_unstable();by_segment.sort_unstable();
        Ok(Self{analysis,by_address,by_segment,indirect,overflow})
    }
    pub fn analysis(&self)->&x::Analysis{&self.analysis}
    pub fn reference(&self,id:usize)->Option<&x::Reference>{self.analysis.references.get(id)}
    /// Exact-key queries; continuation is the ordinal in this query, not a raw ID.
    /// No wrapping, range guessing, or implicit conversion of segmented offsets.
    pub fn page(&self,query:Query,start:usize,limit:usize)->Result<Page,Error>{
        if limit==0||limit>MAX_PAGE{return Err(Error::InvalidPage)}
        let refs=&self.analysis.references;
        let (total,ids):(usize,Box<dyn Iterator<Item=usize>+'_>)=match query{
            Query::SourceAddress(a)=>{
                let lo=refs.partition_point(|r|r.source_address<a);let hi=refs.partition_point(|r|r.source_address<=a);
                (hi-lo,Box::new(lo..hi))
            },
            Query::SourceRow(row)=>{
                let lo=refs.partition_point(|r|r.source_row<row);let hi=refs.partition_point(|r|r.source_row<=row);
                (hi-lo,Box::new(lo..hi))
            },
            Query::TargetAddress(a)=>{
                let lo=self.by_address.partition_point(|v|v.0<a);let hi=self.by_address.partition_point(|v|v.0<=a);
                (hi-lo,Box::new(self.by_address[lo..hi].iter().map(|v|v.1)))
            },
            Query::SegmentOffset{segment:s,offset}=>{
                let key=(segment(s),offset);
                let lo=self.by_segment.partition_point(|v|(v.0,v.1)<key);let hi=self.by_segment.partition_point(|v|(v.0,v.1)<=key);
                (hi-lo,Box::new(self.by_segment[lo..hi].iter().map(|v|v.2)))
            },
            Query::Indirect=>(self.indirect.len(),Box::new(self.indirect.iter().copied())),
            Query::Overflow=>(self.overflow.len(),Box::new(self.overflow.iter().copied())),
        };
        if start>total{return Err(Error::InvalidPage)}
        let count=limit.min(total-start);
        let matches=ids.skip(start).take(count).map(|id|Match{id,reference:refs[id]}).collect();
        let end=start+count;
        Ok(Page{total,next:(end<total).then_some(end),matches})
    }
}
