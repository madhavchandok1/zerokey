import { useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { motion } from 'framer-motion'
import { AlertTriangle, Check, Download, Eye, EyeOff, FileDown, FileUp, KeyRound, LockKeyhole, ShieldCheck, Upload, X } from 'lucide-react'
import type { VaultItem } from '../../types'
import { decryptBackup, downloadText, encodeCsv, encryptBackup, makeVaultExport, parseBackupEnvelope, parseCsvExport, parseJsonExport, type BackupEnvelope, type BackupMode, type VaultExport } from '../../crypto/backup'
import type { PublicUser, VaultKeyEnvelope } from '../../services/api'
import { unlockVaultDataKey } from '../../crypto/vault'

type Props = { items: VaultItem[]; folders: string[]; user: PublicUser; keyEnvelope: VaultKeyEnvelope; initialTab: 'export'|'import'; onClose: () => void; onToast: (message: string) => void; onImport: (items: VaultItem[], folders: string[]) => Promise<void> }
const maxFileSize = 25 * 1024 * 1024

export function DataTransferDialog({ items, folders, user, keyEnvelope, initialTab, onClose, onToast, onImport }: Props) {
  const inputRef = useRef<HTMLInputElement>(null)
  const [format, setFormat] = useState<'json'|'csv'|'zkbackup'>('json')
  const [mode, setMode] = useState<BackupMode>('account-master')
  const [password, setPassword] = useState(''), [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState('')
  const [backup, setBackup] = useState<BackupEnvelope|null>(null), [pendingData, setPendingData] = useState<VaultExport|null>(null), [fileName, setFileName] = useState('')
  const [verifiedMaster, setVerifiedMaster] = useState(false)

  const close = () => { if (!busy) onClose() }
  const exportData = async () => {
    setError(''); setBusy(true)
    try {
      const data = makeVaultExport(items, folders)
      if (format === 'json') { downloadText('zerokey-export.json', JSON.stringify(data, null, 2), 'application/json'); onToast('JSON export downloaded'); onClose(); return }
      if (format === 'csv') { downloadText('zerokey-export.csv', encodeCsv(items, folders), 'text/csv;charset=utf-8'); onToast('CSV export downloaded'); onClose(); return }
      let secret = password
      if (mode === 'account-master') {
        if (!verifiedMaster) { await unlockVaultDataKey(password, keyEnvelope); setVerifiedMaster(true) }
        secret = `${user.email.trim().toLowerCase()}\u0000${password}`
      }
      const encrypted = await encryptBackup(data, secret, mode, mode === 'account-master' ? user.email : undefined)
      downloadText('zerokey-backup.zkbackup', JSON.stringify(encrypted, null, 2), 'application/vnd.zerokey.backup+json')
      onToast('Encrypted ZeroKey backup downloaded'); onClose()
    } catch (exception) { setError(exception instanceof Error ? (mode === 'account-master' && !verifiedMaster ? 'That master password could not unlock this vault.' : exception.message) : 'Could not create the export.') }
    finally { setBusy(false) }
  }

  const readFile = async (file?: File) => {
    if (!file) return
    setError(''); setBackup(null); setPendingData(null); setPassword(''); setVerifiedMaster(false)
    if (file.size > maxFileSize) { setError('Files must be 25 MB or smaller.'); return }
    setBusy(true); setFileName(file.name)
    try {
      const text = await file.text()
      if (file.name.toLowerCase().endsWith('.zkbackup')) {
        const parsed = parseBackupEnvelope(text)
        setBackup(parsed)
      } else {
        const isCsv = file.name.toLowerCase().endsWith('.csv') || !file.name.toLowerCase().endsWith('.json') && !text.trimStart().startsWith('{')
        setPendingData(isCsv ? parseCsvExport(text) : parseJsonExport(text))
      }
    } catch (exception) { setError(exception instanceof Error ? exception.message : 'Could not read this file.') }
    finally { setBusy(false) }
  }

  const unlockBackup = async () => {
    if (!backup) return
    setError(''); setBusy(true)
    try {
      const secret = backup.key_mode === 'account-master' ? `${backup.account_email!.trim().toLowerCase()}\u0000${password}` : password
      setPendingData(await decryptBackup(backup, secret))
    } catch (exception) { setError(exception instanceof Error ? exception.message : 'Could not decrypt this backup.') }
    finally { setBusy(false) }
  }

  const importData = async () => {
    if (!pendingData) return
    setError(''); setBusy(true)
    try { await onImport(pendingData.items, pendingData.folders); onClose() }
    catch (exception) { setError(exception instanceof Error ? exception.message : 'Could not import this data.') }
    finally { setBusy(false) }
  }

  const passwordReady = password.length >= 8 && (mode === 'account-master' || password === confirmPassword)
  const countByType = pendingData?.items.reduce<Record<string,number>>((counts,item) => { counts[item.kind] = (counts[item.kind] ?? 0) + 1; return counts }, {}) ?? {}

  return createPortal(<motion.div className="modal-backdrop data-transfer-backdrop" initial={{opacity:0}} animate={{opacity:1}} exit={{opacity:0}} onMouseDown={event=>event.target===event.currentTarget&&close()}>
    <motion.div className="modal-card wide data-transfer-dialog" initial={{opacity:0,y:8,scale:.99}} animate={{opacity:1,y:0,scale:1}} exit={{opacity:0,y:6,scale:.99}} transition={{duration:.18,ease:'easeOut'}} role="dialog" aria-modal="true" aria-labelledby="data-transfer-title">
      <div className="dialog-header"><div><span className="eyebrow"><span className="eyebrow-line"/>{initialTab==='export'?'VAULT EXPORT':'VAULT IMPORT'}</span><h2 id="data-transfer-title">{initialTab==='export'?'Export your vault':'Import into your vault'}</h2><p>{initialTab==='export'?'Choose a portable format and protect sensitive data.':'Review a backup before adding its items to this vault.'}</p></div><button className="icon-button" type="button" onClick={close} disabled={busy} aria-label={`Close ${initialTab}`}><X size={17}/></button></div>

      {initialTab==='export' ? <div className="data-transfer-body">
        <div className="data-transfer-format-list" role="radiogroup" aria-label="Export format">
          <button type="button" role="radio" aria-checked={format==='json'} className={`data-transfer-format ${format==='json'?'selected':''}`} onClick={()=>{setFormat('json');setError('')}}><span className="data-transfer-format-icon"><FileDown size={17}/></span><span><strong>Standard JSON</strong><small>Portable ZeroKey data with every supported field.</small></span><span className="data-transfer-radio"/></button>
          <button type="button" role="radio" aria-checked={format==='csv'} className={`data-transfer-format ${format==='csv'?'selected':''}`} onClick={()=>{setFormat('csv');setError('')}}><span className="data-transfer-format-icon"><FileDown size={17}/></span><span><strong>CSV spreadsheet</strong><small>Open or edit item rows in spreadsheet apps.</small></span><span className="data-transfer-radio"/></button>
          <button type="button" role="radio" aria-checked={format==='zkbackup'} className={`data-transfer-format ${format==='zkbackup'?'selected':''}`} onClick={()=>{setFormat('zkbackup');setError('')}}><span className="data-transfer-format-icon"><LockKeyhole size={17}/></span><span><strong>Encrypted ZeroKey backup</strong><small>Encrypted locally as an AES-256-GCM .zkbackup file.</small></span><span className="data-transfer-radio"/></button>
        </div>
        {format!=='zkbackup' ? <div className="data-transfer-notice warning"><AlertTriangle size={16}/><span>This export is not encrypted. Anyone with the file can read its contents. Store it somewhere private and delete it when finished.</span></div> : <div className="data-transfer-encryption">
          <span className="data-transfer-subhead">Encryption method</span>
          <div className="data-transfer-mode"><button type="button" className={mode==='account-master'?'active':''} onClick={()=>{setMode('account-master');setPassword('');setConfirmPassword('');setVerifiedMaster(false)}}><KeyRound size={15}/><span><strong>Account credentials</strong><small>Use account email + master password</small></span></button><button type="button" className={mode==='backup-password'?'active':''} onClick={()=>{setMode('backup-password');setPassword('');setConfirmPassword('');setVerifiedMaster(false)}}><ShieldCheck size={15}/><span><strong>Backup password</strong><small>Choose a separate password</small></span></button></div>
          {mode==='account-master' ? <><label className="form-field"><span>Master password</span><div className="data-transfer-password"><input type={showPassword?'text':'password'} autoComplete="current-password" value={password} onChange={event=>{setPassword(event.target.value);setVerifiedMaster(false)}} placeholder="Enter your current master password"/><button type="button" className="field-icon" onClick={()=>setShowPassword(value=>!value)} aria-label={showPassword?'Hide master password':'Show master password'}>{showPassword?<EyeOff size={15}/>:<Eye size={15}/>}</button></div></label><p className="data-transfer-helper">Bound to <strong>{user.email}</strong>. Your master password is verified against this vault before export.</p><div className="data-transfer-notice"><KeyRound size={15}/><span>This backup uses the email and master password you use now. If you change your master password later, restore this backup with the old password from when you exported it.</span></div></> : <><label className="form-field"><span>Backup password</span><div className="data-transfer-password"><input type={showPassword?'text':'password'} autoComplete="new-password" value={password} onChange={event=>setPassword(event.target.value)} placeholder="Create a backup password"/><button type="button" className="field-icon" onClick={()=>setShowPassword(value=>!value)} aria-label={showPassword?'Hide backup password':'Show backup password'}>{showPassword?<EyeOff size={15}/>:<Eye size={15}/>}</button></div><small className="data-transfer-helper">Use at least 8 characters. You’ll need this password to restore the backup.</small></label><label className="form-field"><span>Confirm backup password</span><input type={showPassword?'text':'password'} autoComplete="new-password" value={confirmPassword} onChange={event=>setConfirmPassword(event.target.value)} placeholder="Re-enter your backup password"/>{confirmPassword&&confirmPassword!==password&&<small className="data-transfer-field-error">Passwords do not match.</small>}</label><p className="data-transfer-notice warning"><AlertTriangle size={15}/><span>ZeroKey cannot recover this password. Keep it separately from the backup file.</span></p></>}
        </div>}
        <div className="data-transfer-summary"><span><ShieldCheck size={14}/>{items.length} items · {folders.length} folders</span><span>Nothing is sent to ZeroKey during export.</span></div>
        {error&&<p className="form-error" role="alert">{error}</p>}
        <div className="dialog-footer"><span/><div><button type="button" className="button-secondary" onClick={close}>Cancel</button><button type="button" className="button-primary" onClick={()=>void exportData()} disabled={busy||(format==='zkbackup'&&!passwordReady)}><Download size={14}/>{busy?'Preparing…':'Export data'}</button></div></div>
      </div> : <div className="data-transfer-body">
        {!pendingData && !backup && <><button type="button" className="data-transfer-dropzone" onClick={()=>inputRef.current?.click()}><span><FileUp size={21}/></span><strong>{busy?'Reading file…':'Choose a ZeroKey export file'}</strong><small>JSON, CSV, or encrypted .zkbackup · up to 25 MB</small></button><input ref={inputRef} type="file" accept=".json,.csv,.zkbackup,application/json,text/csv" hidden onChange={event=>void readFile(event.target.files?.[0])}/><div className="data-transfer-notice warning"><AlertTriangle size={16}/><span>Imported entries are added as new items; existing vault items are not overwritten. Imported files are processed in this browser.</span></div></>}
        {backup && !pendingData && <div className="data-transfer-unlock"><span className="data-transfer-format-icon"><LockKeyhole size={18}/></span><div><strong>Encrypted backup</strong><small>{backup.key_mode==='account-master'?'Account credentials backup':'Password protected backup'} · {fileName}</small></div>{backup.key_mode==='account-master'&&<p className="data-transfer-notice warning"><KeyRound size={15}/><span>This backup was made for <strong>{backup.account_email}</strong>. You can restore it into this signed-in vault without access to that account. Enter the master password used when the backup was created. If it was changed later, use the previous password.</span></p>}{backup.key_mode==='backup-password'&&<p className="data-transfer-notice"><ShieldCheck size={15}/><span>This backup can be restored into any signed-in vault with the separate backup password.</span></p>}<label className="form-field"><span>{backup.key_mode==='account-master'?'Master password from export time':'Backup password'}</span><div className="data-transfer-password"><input autoFocus type={showPassword?'text':'password'} autoComplete="current-password" value={password} onChange={event=>setPassword(event.target.value)} placeholder={backup.key_mode==='account-master'?'Enter the master password used for export':'Enter the password used for this backup'}/><button type="button" className="field-icon" onClick={()=>setShowPassword(value=>!value)} aria-label={showPassword?'Hide password':'Show password'}>{showPassword?<EyeOff size={15}/>:<Eye size={15}/>}</button></div></label><button type="button" className="button-secondary data-transfer-unlock-button" disabled={!password||busy} onClick={()=>void unlockBackup()}>{busy?'Decrypting…':'Decrypt and preview'}</button></div>}
        {pendingData && <><div className="data-transfer-preview"><div><span className="data-transfer-preview-icon"><Check size={17}/></span><span><strong>Ready to import</strong><small>{fileName||'Encrypted backup'} · contents validated</small></span></div><strong>{pendingData.items.length} items</strong><div className="data-transfer-types">{Object.entries(countByType).map(([kind,count])=><span key={kind}>{kind}<b>{count}</b></span>)}{pendingData.items.length===0&&<span>No items in this file</span>}</div><p>{pendingData.folders.length} folders will be added. Existing items stay unchanged; imported item IDs are regenerated.</p></div><div className="data-transfer-notice"><ShieldCheck size={15}/><span>Once imported, each item is encrypted individually with your unlocked vault key before it is saved.</span></div></>}
        {error&&<p className="form-error" role="alert">{error}</p>}
        <div className="dialog-footer"><span/><div>{pendingData&&<button type="button" className="button-secondary" onClick={()=>{setPendingData(null);setBackup(null);setPassword('');setError('')}}>Choose another file</button>}<button type="button" className="button-secondary" onClick={close}>Cancel</button>{pendingData&&<button type="button" className="button-primary" disabled={busy} onClick={()=>void importData()}><Upload size={14}/>{busy?'Importing…':'Import items'}</button>}</div></div>
      </div>}
    </motion.div>
  </motion.div>, document.body)
}
