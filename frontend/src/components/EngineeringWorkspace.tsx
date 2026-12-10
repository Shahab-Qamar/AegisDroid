import { useRef, useState } from 'react';
import { FolderOpen, UploadCloud } from 'lucide-react';

export default function EngineeringWorkspace({ onSelect }: { onSelect: (file: File) => void }) {
    const input = useRef<HTMLInputElement>(null);
    const [dragging, setDragging] = useState(false);
    const [error, setError] = useState('');
    function select(files: FileList | null) {
        if (!files?.length) return;
        if (files.length !== 1 || !files[0].name.toLowerCase().endsWith('.apk')) {
            setError('Select one Android APK file (.apk).');
            return;
        }
        onSelect(files[0]);
    }
    return <section className="ad-upload" aria-label="Android APK analysis">
        <button type="button" className={dragging ? 'is-over' : ''}
            onClick={() => input.current?.click()}
            onDragOver={event => { event.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={event => { event.preventDefault(); setDragging(false); select(event.dataTransfer.files); }}>
            <UploadCloud size={34}/>
            <strong>Drop your APK here</strong>
            <span>Choose an APK, then start your scan.</span>
            <b><FolderOpen size={17}/>Browse APK</b>
        </button>
        <input hidden ref={input} type="file" accept=".apk" onChange={event => {
            select(event.target.files);
            event.target.value = '';
        }}/>
        {error && <p role="alert">{error}</p>}
    </section>;
}
