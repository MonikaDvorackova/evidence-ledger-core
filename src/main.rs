use sha2::{Digest, Sha256}; use std::{env,fs::{self,OpenOptions},io::{BufRead,BufReader,Write},path::Path};
const ZERO:&str="0000000000000000000000000000000000000000000000000000000000000000";
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{:02x}",x)).collect()}
fn unhex(s:&str)->Result<Vec<u8>,String>{if s.len()%2!=0{return Err("odd hex length".into());};(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).map_err(|e|e.to_string())).collect()}
fn hash(seq:u64,prev:&str,payload:&[u8])->String{let mut h=Sha256::new();h.update(seq.to_be_bytes());h.update(prev.as_bytes());h.update((payload.len() as u64).to_be_bytes());h.update(payload);hex(&h.finalize())}
fn verify(path:&str)->Result<usize,String>{if !Path::new(path).exists(){return Err("ledger does not exist".into())}let f=fs::File::open(path).map_err(|e|e.to_string())?;let mut prev=ZERO.to_string();let mut n=0usize;for (i,line) in BufReader::new(f).lines().enumerate(){let l=line.map_err(|e|e.to_string())?;let p:Vec<&str>=l.split('|').collect();if p.len()!=4{return Err(format!("malformed record {}",i))}let seq:u64=p[0].parse().map_err(|_|format!("bad sequence {}",i))?;let payload=unhex(p[2])?;if seq!=i as u64||p[1]!=prev||p[3]!=hash(seq,&prev,&payload){return Err(format!("integrity failure at record {}",i))}prev=p[3].to_string();n+=1}Ok(n)}
struct AppendLock { path: String, _file: fs::File }
impl AppendLock {
    fn acquire(path: &str) -> Result<Self,String> {
        let file=OpenOptions::new().write(true).create_new(true).open(path).map_err(|e|format!("cannot acquire append lock: {e}"))?;
        Ok(Self{path:path.to_string(),_file:file})
    }
}
impl Drop for AppendLock {
    fn drop(&mut self) { let _=fs::remove_file(&self.path); }
}
fn append(path:&str,event:&str)->Result<(),String>{let lock_path=format!("{path}.lock");let _lock=AppendLock::acquire(&lock_path)?;let n=if Path::new(path).exists(){verify(path)?}else{0};let mut prev=ZERO.to_string();if n>0{let f=fs::File::open(path).map_err(|e|e.to_string())?;let last=BufReader::new(f).lines().last().ok_or("missing last record")?.map_err(|e|e.to_string())?;prev=last.split('|').nth(3).unwrap().to_string()}let payload=event.as_bytes();let h=hash(n as u64,&prev,payload);let mut f=OpenOptions::new().create(true).append(true).open(path).map_err(|e|e.to_string())?;writeln!(f,"{}|{}|{}|{}",n,prev,hex(payload),h).map_err(|e|e.to_string())?;Ok(())}
fn main(){let a:Vec<String>=env::args().collect();let result=match a.get(1).map(String::as_str){Some("append") if a.len()>=4=>append(&a[2],&a[3]).map(|_|println!("appended")),Some("verify") if a.len()>=3=>verify(&a[2]).map(|n|println!("valid records: {n}")),_=>{eprintln!("usage: evidence-ledger-core append|verify FILE [EVENT]");std::process::exit(2)}};if let Err(e)=result{eprintln!("error: {e}");std::process::exit(1)}}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_locked_append() {
        let path=std::env::temp_dir().join(format!("ledger-lock-test-{}",std::process::id()));
        let p=path.to_str().unwrap();
        let lock_path=format!("{p}.lock");
        let lock=AppendLock::acquire(&lock_path).unwrap();
        assert!(append(p,"blocked").is_err());
        drop(lock);
        append(p,"allowed").unwrap();
        fs::remove_file(p).unwrap();
    }
    #[test]
    fn ledger_integrity() {
        let path = std::env::temp_dir().join(format!("ledger-test-{}-{:?}",std::process::id(),std::thread::current().id()));
        let p = path.to_str().unwrap();
        let _ = fs::remove_file(p);
        assert!(verify(p).is_err());
        append(p,"first").unwrap();
        append(p,"second").unwrap();
        assert_eq!(verify(p).unwrap(),2);
        let data = fs::read_to_string(p).unwrap();
        fs::write(p,data.replacen("6669727374","6669727375",1)).unwrap();
        assert!(verify(p).is_err());
        fs::remove_file(p).unwrap();
    }
}
