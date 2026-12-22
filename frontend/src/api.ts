export type Dashboard={events:number;incidents:number;uploads:number;mode:string};
export type Incident={id:string;title:string;severity:string;outcome:string;confidence:string;hypothesis:string;rule_id:string};
export type Event={id:string;ts:string;username:string;ip:string;action:string};
export type Detail=Incident & {evidence:(Event & {note:string;event_id:string})[];steps:{action:string;detail:string;created_at:string}[];source:{sha256:string;name:string};audit:{supported_event_count:number;hypothesis_verified:boolean;unknowns:string[];contradictions_checked:boolean}};
export async function get<T>(url:string):Promise<T>{const r=await fetch(url);if(!r.ok)throw new Error(await r.text());return r.json();}
export async function upload(file:File){const data=new FormData();data.append('file',file);const r=await fetch('/api/uploads',{method:'POST',body:data});if(!r.ok)throw new Error(await r.text());return r.json();}
