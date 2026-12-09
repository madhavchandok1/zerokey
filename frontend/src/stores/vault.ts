import { create } from 'zustand'
import type { Section, VaultItem } from '../types'

type Store = {
  items: VaultItem[]; selectedId: string; section: Section; search: string
  setSection:(section:Section)=>void; setSearch:(search:string)=>void; select:(id:string)=>void
  hydrate:(items:VaultItem[])=>void; setItems:(items:VaultItem[])=>void
}

export const useVault = create<Store>((set) => ({
  items:[], selectedId:'', section:'All Items', search:'',
  setSection:(section)=>set({section}), setSearch:(search)=>set({search}), select:(selectedId)=>set({selectedId}),
  hydrate:(items)=>set({items,selectedId:'',section:'All Items',search:''}),
  setItems:(items)=>set((state)=>({items,selectedId:items.some(item=>item.id===state.selectedId)?state.selectedId:''})),
}))
