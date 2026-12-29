//! An independent Solana state/authority plane for PeerNet agents.
//! It does not run inference, execute network requests or move user funds.
#![allow(unexpected_cfgs)]
use solana_program::{
    account_info::AccountInfo, clock::Clock, entrypoint::ProgramResult,
    program::{invoke, invoke_signed}, program_error::ProgramError, pubkey::Pubkey,
    rent::Rent, system_instruction, system_program, sysvar::Sysvar,
};

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub const SEED: &[u8] = b"mpn-agent-v1";
pub const MAX_LEASE_SLOTS: u64 = 7200;
pub const SPACE: usize = 240;
const MAGIC: &[u8; 8] = b"MPNAGT01";
const ZERO: [u8; 32] = [0; 32];

#[repr(u32)]
#[derive(Debug, PartialEq, Eq)]
pub enum Fault {
    InvalidState = 1, InvalidIdentity, Unauthorized, EpochMismatch, InvalidLease,
    LeaseExpired, SequenceMismatch, ParentMismatch, InvalidRoot, Overflow, InvalidAccounts,
}
impl From<Fault> for ProgramError {
    fn from(e: Fault) -> Self { ProgramError::Custom(e as u32) }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentState {
    pub owner: Pubkey,
    pub agent_id: [u8; 32],
    pub delegate: Pubkey,
    pub bump: u8,
    pub epoch: u64,
    pub lease_until: u64,
    pub sequence: u64,
    pub last_commit_slot: u64,
    pub previous_checkpoint: [u8; 32],
    pub checkpoint: [u8; 32],
    pub receipt_root: [u8; 32],
}
fn arr<const N: usize>(d: &[u8], offset: usize) -> [u8; N] {
    // All callers validate the complete fixed layout length before reading.
    d[offset..offset + N].try_into().unwrap()
}
fn integer(d: &[u8], offset: usize) -> u64 { u64::from_le_bytes(arr(d, offset)) }
fn put(d: &mut [u8], offset: usize, value: &[u8]) { d[offset..offset+value.len()].copy_from_slice(value); }

impl AgentState {
    pub fn new(owner: Pubkey, agent_id: [u8;32], genesis: [u8;32], bump:u8, slot:u64) -> Result<Self,ProgramError> {
        if owner == Pubkey::default() || agent_id == ZERO { return Err(Fault::InvalidIdentity.into()); }
        if genesis == ZERO { return Err(Fault::InvalidRoot.into()); }
        Ok(Self { owner, agent_id, delegate:Pubkey::default(), bump, epoch:0,
            lease_until:0, sequence:0, last_commit_slot:slot, previous_checkpoint:ZERO,
            checkpoint:genesis, receipt_root:ZERO })
    }
    pub fn decode(d:&[u8]) -> Result<Self,ProgramError> {
        if d.len()!=SPACE || &d[..8]!=MAGIC || d[8]!=1 || d[10..16]!=[0;6] {
            return Err(Fault::InvalidState.into());
        }
        let s=Self { bump:d[9], owner:Pubkey::new_from_array(arr(d,16)), agent_id:arr(d,48),
            delegate:Pubkey::new_from_array(arr(d,80)), epoch:integer(d,112),
            lease_until:integer(d,120), sequence:integer(d,128), last_commit_slot:integer(d,136),
            previous_checkpoint:arr(d,144), checkpoint:arr(d,176), receipt_root:arr(d,208) };
        if s.owner==Pubkey::default() || s.agent_id==ZERO || s.checkpoint==ZERO ||
            (s.delegate==Pubkey::default())!=(s.lease_until==0) ||
            s.delegate==s.owner ||
            (s.epoch==0 && (s.delegate!=Pubkey::default() || s.sequence!=0)) ||
            (s.sequence==0 && (s.previous_checkpoint!=ZERO || s.receipt_root!=ZERO)) ||
            (s.sequence>0 && (s.previous_checkpoint==ZERO || s.previous_checkpoint==s.checkpoint || s.receipt_root==ZERO)) {
            return Err(Fault::InvalidState.into());
        }
        Ok(s)
    }
    pub fn encode(&self,d:&mut [u8]) -> ProgramResult {
        if d.len()!=SPACE { return Err(Fault::InvalidState.into()); }
        d.fill(0);put(d,0,MAGIC);d[8]=1;d[9]=self.bump;
        put(d,16,self.owner.as_ref());put(d,48,&self.agent_id);put(d,80,self.delegate.as_ref());
        put(d,112,&self.epoch.to_le_bytes());put(d,120,&self.lease_until.to_le_bytes());
        put(d,128,&self.sequence.to_le_bytes());put(d,136,&self.last_commit_slot.to_le_bytes());
        put(d,144,&self.previous_checkpoint);put(d,176,&self.checkpoint);put(d,208,&self.receipt_root);
        Ok(())
    }
    fn owner_epoch(&self,signer:&Pubkey,expected:u64)->ProgramResult {
        if signer!=&self.owner { return Err(Fault::Unauthorized.into()); }
        if expected!=self.epoch { return Err(Fault::EpochMismatch.into()); }
        Ok(())
    }
    pub fn delegate(&mut self,signer:&Pubkey,expected:u64,delegate:Pubkey,until:u64,slot:u64)->ProgramResult {
        self.owner_epoch(signer,expected)?;
        if delegate==Pubkey::default() || delegate==self.owner || until<=slot ||
           until.checked_sub(slot).ok_or(Fault::Overflow)?>MAX_LEASE_SLOTS || slot<self.last_commit_slot {
            return Err(Fault::InvalidLease.into());
        }
        let epoch=self.epoch.checked_add(1).ok_or(Fault::Overflow)?;
        self.epoch=epoch;self.delegate=delegate;self.lease_until=until;
        Ok(())
    }
    pub fn revoke(&mut self,signer:&Pubkey,expected:u64)->ProgramResult {
        self.owner_epoch(signer,expected)?;
        if self.delegate==Pubkey::default() { return Err(Fault::InvalidLease.into()); }
        let epoch=self.epoch.checked_add(1).ok_or(Fault::Overflow)?;
        self.epoch=epoch;self.delegate=Pubkey::default();self.lease_until=0;
        Ok(())
    }
    pub fn commit(&mut self,signer:&Pubkey,epoch:u64,next:u64,parent:[u8;32],checkpoint:[u8;32],receipt:[u8;32],slot:u64)->ProgramResult {
        if epoch!=self.epoch { return Err(Fault::EpochMismatch.into()); }
        if self.delegate==Pubkey::default() || signer!=&self.delegate { return Err(Fault::Unauthorized.into()); }
        if slot>=self.lease_until || slot<self.last_commit_slot { return Err(Fault::LeaseExpired.into()); }
        if next!=self.sequence.checked_add(1).ok_or(Fault::Overflow)? { return Err(Fault::SequenceMismatch.into()); }
        if parent!=self.checkpoint { return Err(Fault::ParentMismatch.into()); }
        if checkpoint==ZERO || checkpoint==parent || receipt==ZERO { return Err(Fault::InvalidRoot.into()); }
        self.sequence=next;self.previous_checkpoint=parent;self.checkpoint=checkpoint;
        self.receipt_root=receipt;self.last_commit_slot=slot;
        Ok(())
    }
}

#[derive(Debug,PartialEq,Eq)]
pub enum Command {
    Init{agent:[u8;32],genesis:[u8;32]},
    Lease{epoch:u64,delegate:Pubkey,until:u64},
    Revoke{epoch:u64},
    Checkpoint{epoch:u64,sequence:u64,parent:[u8;32],checkpoint:[u8;32],receipt:[u8;32]},
}
pub fn parse(data:&[u8])->Result<Command,ProgramError>{
    match (data.first().copied(),data.len()) {
        (Some(0),65)=>Ok(Command::Init{agent:arr(data,1),genesis:arr(data,33)}),
        (Some(1),49)=>Ok(Command::Lease{epoch:integer(data,1),delegate:Pubkey::new_from_array(arr(data,9)),until:integer(data,41)}),
        (Some(2),9)=>Ok(Command::Revoke{epoch:integer(data,1)}),
        (Some(3),113)=>Ok(Command::Checkpoint{epoch:integer(data,1),sequence:integer(data,9),parent:arr(data,17),checkpoint:arr(data,49),receipt:arr(data,81)}),
        _=>Err(ProgramError::InvalidInstructionData)
    }
}

pub fn derive(program_id:&Pubkey,owner:&Pubkey,agent:&[u8;32])->(Pubkey,u8) {
    Pubkey::find_program_address(&[SEED,owner.as_ref(),agent],program_id)
}
/// Validate exact account metadata before any read or state transition.
fn load(program_id:&Pubkey,signer:&AccountInfo,account:&AccountInfo)->Result<AgentState,ProgramError> {
    if !signer.is_signer { return Err(ProgramError::MissingRequiredSignature); }
    if !account.is_writable || account.executable || signer.key==account.key || account.owner!=program_id {
        return Err(Fault::InvalidAccounts.into());
    }
    let state=AgentState::decode(&account.try_borrow_data()?)?;
    let (expected,bump)=derive(program_id,&state.owner,&state.agent_id);
    if account.key!=&expected || bump!=state.bump {return Err(Fault::InvalidIdentity.into());}
    Ok(state)
}
pub fn process_instruction(program_id:&Pubkey,accounts:&[AccountInfo],data:&[u8])->ProgramResult {
    let cmd=parse(data)?;
    if let Command::Init{agent,genesis}=cmd {
        let [owner,account,system]=accounts else {return Err(Fault::InvalidAccounts.into());};
        if !owner.is_signer {return Err(ProgramError::MissingRequiredSignature);}
        if !owner.is_writable || !account.is_writable || owner.executable || account.executable ||
           owner.key==account.key || owner.owner!=&system_program::ID || !owner.data_is_empty() ||
           system.key!=&system_program::ID || !system.executable ||
           account.owner!=&system_program::ID || !account.data_is_empty() {
            return Err(Fault::InvalidAccounts.into());
        }
        let (expected,bump)=derive(program_id,owner.key,&agent);
        if account.key!=&expected {return Err(Fault::InvalidIdentity.into());}
        let state=AgentState::new(*owner.key,agent,genesis,bump,Clock::get()?.slot)?;
        let minimum=Rent::get()?.minimum_balance(SPACE);
        let bs=[bump];let signer_seeds:&[&[u8]]=&[SEED,owner.key.as_ref(),&agent,&bs];
        let seeds=&[signer_seeds];
        // A third party may pre-fund the PDA. Do not strand that identity.
        // Initialization only creates the rent-exempt state account; no spend,
        // transfer, withdrawal, escrow, or token instruction is exposed.
        if account.lamports()==0 {
            invoke_signed(&system_instruction::create_account(owner.key,account.key,minimum,SPACE as u64,program_id),
                &[owner.clone(),account.clone(),system.clone()],seeds)?;
        } else {
            let shortfall=minimum.saturating_sub(account.lamports());
            if shortfall>0 {
                invoke(&system_instruction::transfer(owner.key,account.key,shortfall),
                    &[owner.clone(),account.clone(),system.clone()])?;
            }
            invoke_signed(&system_instruction::allocate(account.key,SPACE as u64),&[account.clone(),system.clone()],seeds)?;
            invoke_signed(&system_instruction::assign(account.key,program_id),&[account.clone(),system.clone()],seeds)?;
        }
        return state.encode(&mut account.try_borrow_mut_data()?);
    }
    let [signer,account]=accounts else {return Err(Fault::InvalidAccounts.into());};
    let mut state=load(program_id,signer,account)?;
    match cmd {
        Command::Lease{epoch,delegate,until}=>state.delegate(signer.key,epoch,delegate,until,Clock::get()?.slot)?,
        Command::Revoke{epoch}=>state.revoke(signer.key,epoch)?,
        Command::Checkpoint{epoch,sequence,parent,checkpoint,receipt}=>state.commit(signer.key,epoch,sequence,parent,checkpoint,receipt,Clock::get()?.slot)?,
        Command::Init{..}=>unreachable!()
    }
    state.encode(&mut account.try_borrow_mut_data()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pk(v:u8)->Pubkey{Pubkey::new_from_array([v;32])}
    fn state()->AgentState{AgentState::new(pk(1),[2;32],[3;32],254,10).unwrap()}
    fn failure(err:Fault)->ProgramError{err.into()}
    #[test]
    fn exact_fixed_layout_and_corrupt_state_denied(){
        let s=state();let mut buf=[0u8;SPACE];s.encode(&mut buf).unwrap();
        assert_eq!(buf.len(),240);assert_eq!(&buf[..8],MAGIC);
        assert_eq!(AgentState::decode(&buf),Ok(s));
        assert!(AgentState::decode(&buf[..239]).is_err());
        for at in [0,8,10,16,48,80,120,128,144,208] {
            let mut changed=buf;
            match at {16|48=>changed[at..at+32].fill(0),_=>changed[at]^=1}
            assert!(AgentState::decode(&changed).is_err(),"offset {at}");
        }
        assert!(AgentState::new(pk(0),[2;32],[3;32],254,10).is_err());
        assert!(AgentState::new(pk(1),ZERO,[3;32],254,10).is_err());
        assert!(AgentState::new(pk(1),[2;32],ZERO,254,10).is_err());
    }
    #[test]
    fn lease_is_owner_grant_epoch_fenced_and_bounded(){
        let mut s=state();let initial=s.clone();
        assert_eq!(s.delegate(&pk(9),0,pk(4),20,10),Err(failure(Fault::Unauthorized)));
        assert_eq!(s.delegate(&pk(1),1,pk(4),20,10),Err(failure(Fault::EpochMismatch)));
        for (delegate,until,slot) in [(pk(0),20,10),(pk(1),20,10),(pk(4),10,10),
            (pk(4),7211,10),(pk(4),20,9)] {
            assert_eq!(s.delegate(&pk(1),0,delegate,until,slot),Err(failure(Fault::InvalidLease)));
        }
        assert_eq!(s,initial);s.delegate(&pk(1),0,pk(4),20,10).unwrap();
        assert_eq!((s.epoch,s.lease_until,s.delegate),(1,20,pk(4)));
        assert_eq!(s.delegate(&pk(1),0,pk(5),21,11),Err(failure(Fault::EpochMismatch)));
        s.delegate(&pk(1),1,pk(5),21,11).unwrap();
        assert_eq!(s.epoch,2);
        assert_eq!(s.commit(&pk(4),1,1,[3;32],[5;32],[6;32],12),Err(failure(Fault::EpochMismatch)));
        assert_eq!(s.commit(&pk(4),2,1,[3;32],[5;32],[6;32],12),Err(failure(Fault::Unauthorized)));
    }
    #[test]
    fn commit_compare_and_swap_exact_previous_receipt_and_expiry(){
        let mut s=state();s.delegate(&pk(1),0,pk(4),20,10).unwrap();
        let prev=s.clone();
        assert_eq!(s.commit(&pk(1),1,1,[3;32],[5;32],[6;32],11),Err(failure(Fault::Unauthorized)));
        assert_eq!(s.commit(&pk(4),1,1,[3;32],[5;32],[6;32],20),Err(failure(Fault::LeaseExpired)));
        assert_eq!(s.commit(&pk(4),1,2,[3;32],[5;32],[6;32],11),Err(failure(Fault::SequenceMismatch)));
        assert_eq!(s.commit(&pk(4),1,1,[7;32],[5;32],[6;32],11),Err(failure(Fault::ParentMismatch)));
        for (checkpoint,receipt) in [(ZERO,[6;32]),([3;32],[6;32]),([5;32],ZERO)]{
            assert_eq!(s.commit(&pk(4),1,1,[3;32],checkpoint,receipt,11),Err(failure(Fault::InvalidRoot)));
        }
        assert_eq!(s,prev);
        s.commit(&pk(4),1,1,[3;32],[5;32],[6;32],19).unwrap();
        assert_eq!(s.previous_checkpoint,[3;32]);assert_eq!(s.checkpoint,[5;32]);assert_eq!(s.receipt_root,[6;32]);
        assert_eq!(s.last_commit_slot,19);
        let committed=s.clone();
        assert_eq!(s.commit(&pk(4),1,1,[3;32],[5;32],[6;32],19),Err(failure(Fault::SequenceMismatch)));
        assert_eq!(s.commit(&pk(4),1,2,[5;32],[7;32],[8;32],18),Err(failure(Fault::LeaseExpired)));
        assert_eq!(s,committed);
    }
    #[test]
    fn revocation_and_new_lease_preserve_checkpoint_global_sequence(){
        let mut s=state();s.delegate(&pk(1),0,pk(4),20,10).unwrap();
        s.commit(&pk(4),1,1,[3;32],[5;32],[6;32],11).unwrap();
        assert_eq!(s.revoke(&pk(4),1),Err(failure(Fault::Unauthorized)));
        s.revoke(&pk(1),1).unwrap();
        assert_eq!(s.revoke(&pk(1),1),Err(failure(Fault::EpochMismatch)));
        assert_eq!(s.commit(&pk(4),1,2,[5;32],[7;32],[8;32],12),Err(failure(Fault::EpochMismatch)));
        assert_eq!(s.delegate,Pubkey::default());assert_eq!(s.lease_until,0);
        s.delegate(&pk(1),2,pk(4),30,25).unwrap();
        assert_eq!(s.epoch,3);
        assert_eq!(s.commit(&pk(4),1,2,[5;32],[7;32],[8;32],26),Err(failure(Fault::EpochMismatch)));
        s.commit(&pk(4),3,2,[5;32],[7;32],[8;32],26).unwrap();
        assert_eq!((s.sequence,s.epoch),(2,3));
        let mut data=[0u8;SPACE];s.encode(&mut data).unwrap();assert_eq!(AgentState::decode(&data),Ok(s));
    }
    #[test]
    fn integer_overflow_does_not_mutate(){
        let mut s=state();s.epoch=u64::MAX;
        let prev=s.clone();assert_eq!(s.delegate(&pk(1),u64::MAX,pk(4),20,10),Err(failure(Fault::Overflow)));assert_eq!(s,prev);
        s.delegate=pk(4);s.lease_until=20;let prev=s.clone();
        assert_eq!(s.revoke(&pk(1),u64::MAX),Err(failure(Fault::Overflow)));assert_eq!(s,prev);
        s.sequence=u64::MAX;let prev=s.clone();
        assert_eq!(s.commit(&pk(4),u64::MAX,0,[3;32],[5;32],[6;32],11),Err(failure(Fault::Overflow)));assert_eq!(s,prev);
    }
    #[test]
    fn fixed_abi_refuses_unknown_trailing_and_truncated(){
        let mut init=vec![0];init.extend_from_slice(&[2;32]);init.extend_from_slice(&[3;32]);
        assert_eq!(parse(&init),Ok(Command::Init{agent:[2;32],genesis:[3;32]}));
        let mut lease=vec![1];lease.extend_from_slice(&1u64.to_le_bytes());lease.extend_from_slice(pk(4).as_ref());lease.extend_from_slice(&20u64.to_le_bytes());
        assert_eq!(parse(&lease),Ok(Command::Lease{epoch:1,delegate:pk(4),until:20}));
        let mut revoke=vec![2];revoke.extend_from_slice(&2u64.to_le_bytes());
        assert_eq!(parse(&revoke),Ok(Command::Revoke{epoch:2}));
        let mut commit=vec![3];commit.extend_from_slice(&1u64.to_le_bytes());commit.extend_from_slice(&2u64.to_le_bytes());commit.extend_from_slice(&[3;32]);commit.extend_from_slice(&[4;32]);commit.extend_from_slice(&[5;32]);
        assert_eq!(parse(&commit),Ok(Command::Checkpoint{epoch:1,sequence:2,parent:[3;32],checkpoint:[4;32],receipt:[5;32]}));
        for mut cmd in [init,lease,revoke,commit]{
            assert_eq!(parse(&cmd[..cmd.len()-1]),Err(ProgramError::InvalidInstructionData));
            cmd.push(0);assert_eq!(parse(&cmd),Err(ProgramError::InvalidInstructionData));
        }
        assert!(parse(&[]).is_err());assert!(parse(&[4;65]).is_err());
    }
    #[test]
    fn account_constraints_and_actual_revoke_handler(){
        let program=pk(11);let owner=pk(1);let other=pk(7);let system=system_program::ID;
        let agent=[2;32];let (address,bump)=derive(&program,&owner,&agent);
        assert_ne!(derive(&program,&other,&agent).0,address);
        let mut s=AgentState::new(owner,agent,[3;32],bump,10).unwrap();
        s.delegate(&owner,0,pk(4),20,10).unwrap();
        let mut data=[0;SPACE];s.encode(&mut data).unwrap();
        let mut ownerlam=1;let mut ownerdata=[];let mut statelam=1;
        let signer=AccountInfo::new(&owner,true,false,&mut ownerlam,&mut ownerdata,&system,false,0);
        let account=AccountInfo::new(&address,false,true,&mut statelam,&mut data,&program,false,0);
        let mut revoke=vec![2];revoke.extend_from_slice(&1u64.to_le_bytes());
        let mut bad_signer=signer.clone();bad_signer.is_signer=false;
        assert_eq!(process_instruction(&program,&[bad_signer,account.clone()],&revoke),Err(ProgramError::MissingRequiredSignature));
        let mut ro=account.clone();ro.is_writable=false;
        assert_eq!(process_instruction(&program,&[signer.clone(),ro],&revoke),Err(failure(Fault::InvalidAccounts)));
        let mut wrong_owner=account.clone();wrong_owner.owner=&system;
        assert_eq!(process_instruction(&program,&[signer.clone(),wrong_owner],&revoke),Err(failure(Fault::InvalidAccounts)));
        let mut wrong_pda=account.clone();wrong_pda.key=&other;
        assert_eq!(process_instruction(&program,&[signer.clone(),wrong_pda],&revoke),Err(failure(Fault::InvalidIdentity)));
        assert_eq!(AgentState::decode(&account.try_borrow_data().unwrap()).unwrap(),s);
        process_instruction(&program,&[signer.clone(),account.clone()],&revoke).unwrap();
        assert_eq!(process_instruction(&program,&[signer,account.clone()],&revoke),Err(failure(Fault::EpochMismatch)));
        let stored=AgentState::decode(&account.try_borrow_data().unwrap()).unwrap();
        assert_eq!(stored.epoch,2);assert_eq!(stored.delegate,Pubkey::default());
        assert_eq!(stored.checkpoint,[3;32]);
    }
}
