(function () {
    const input = document.getElementById('key');
    if (!input) return;
    const pattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    const hint = document.getElementById('keyHint');
    const paste = document.getElementById('pasteKey');
    const fileButton = document.getElementById('keyFileBtn');
    const fileInput = document.getElementById('keyFile');

    function useKey(text) {
        const found = text.match(/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/i);
        if (!found) {
            hint.className = 'hint bad';
            hint.textContent = "We couldn't find a key in that.";
            return;
        }
        input.value = found[0];
        input.dispatchEvent(new Event('input'));
    }

    if (navigator.clipboard && navigator.clipboard.readText) {
        paste.addEventListener('click', async function () {
            try {
                useKey(await navigator.clipboard.readText());
            } catch (e) {
                input.focus();
                hint.className = 'hint';
                hint.textContent = 'Paste your key into the box.';
            }
        });
    } else {
        paste.hidden = true;
        fileButton.style.gridColumn = '1 / -1';
    }

    fileButton.addEventListener('click', function () { fileInput.click(); });
    fileInput.addEventListener('change', function () {
        const file = fileInput.files[0];
        if (!file) return;
        if (file.size > 4096) {
            useKey('');
        } else {
            file.text().then(useKey);
        }
        fileInput.value = '';
    });

    input.addEventListener('input', function () {
        const value = input.value.trim();
        const valid = pattern.test(value);
        const show = value.length > 0 && !valid;
        input.classList.toggle('invalid', show);
        hint.className = 'hint' + (show ? ' bad' : valid ? ' good' : '');
        hint.textContent = show ? 'A full key has 36 characters with dashes.' : valid ? 'Key format looks right.' : '';
    });
})();

(function () {
    if (!document.getElementById('copyKey')) return;
    const copyBtn = document.getElementById('copyKey');
    const key = copyBtn.dataset.key;
    const downloadBtn = document.getElementById('downloadKey');
    const saved = document.getElementById('savedCheck');
    const next = document.getElementById('continueBtn');

    copyBtn.addEventListener('click', async function () {
        try {
            await navigator.clipboard.writeText(key);
            copyBtn.textContent = 'Copied';
        } catch (e) {
            const range = document.createRange();
            range.selectNodeContents(document.querySelector('.key-segments'));
            const selection = window.getSelection();
            selection.removeAllRanges();
            selection.addRange(range);
            copyBtn.textContent = 'Press copy on your device';
        }
    });

    downloadBtn.addEventListener('click', function () {
        const blob = new Blob(['Stowkey access key\n\n' + key + '\n'], { type: 'text/plain' });
        const link = document.createElement('a');
        link.href = URL.createObjectURL(blob);
        link.download = 'stowkey-key.txt';
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
        downloadBtn.textContent = 'Downloaded';
    });

    saved.addEventListener('change', function () { next.disabled = !saved.checked; });
    next.disabled = !saved.checked;
})();

(function () {
    const menus = document.querySelectorAll('.more');
    menus.forEach(function (menu) {
        menu.addEventListener('toggle', function () {
            if (!menu.open) return;
            menus.forEach(function (other) { if (other !== menu) other.open = false; });
        });
    });
    document.addEventListener('click', function (event) {
        menus.forEach(function (menu) { if (!menu.contains(event.target)) menu.open = false; });
    });
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') menus.forEach(function (menu) { menu.open = false; });
    });

    const toast = document.querySelector('.toast');
    if (toast) setTimeout(function () { toast.remove(); }, toast.querySelector('form') ? 10000 : 5000);

    document.querySelectorAll('.confirm-form').forEach(function (form) {
        const button = form.querySelector('button');
        const label = button.textContent;
        form.addEventListener('submit', function (event) {
            if (button.classList.contains('armed')) return;
            event.preventDefault();
            button.classList.add('armed');
            button.textContent = form.dataset.armed || 'Yes, delete forever';
            setTimeout(function () {
                button.classList.remove('armed');
                button.textContent = label;
            }, 5000);
        });
    });

    const search = document.getElementById('search');
    if (search) {
        const items = document.querySelectorAll('.file-item');
        const none = document.getElementById('noMatch');
        search.addEventListener('input', function () {
            const query = search.value.trim().toLowerCase();
            let shown = 0;
            items.forEach(function (item) {
                const match = item.dataset.name.includes(query);
                item.hidden = !match;
                if (match) shown++;
            });
            none.hidden = shown > 0;
        });
    }

    const zone = document.getElementById('dropZone');
    if (zone) {
        const input = document.getElementById('fileInput');
        const pick = document.getElementById('pickBtn');
        const progress = document.getElementById('progress');
        const bar = document.getElementById('progressBar');
        const label = document.getElementById('progressLabel');
        const pct = document.getElementById('progressPct');
        const error = document.getElementById('uploadError');
        let busy = false;

        function finish(message) {
            busy = false;
            pick.disabled = false;
            progress.hidden = true;
            error.textContent = message;
            input.value = '';
        }

        function formatSize(bytes) {
            if (bytes < 1024) return bytes + ' B';
            if (bytes < 1048576) return Math.round(bytes / 1024) + ' KB';
            if (bytes < 1073741824) return (bytes / 1048576).toFixed(1) + ' MB';
            return (bytes / 1073741824).toFixed(1).replace(/\.0$/, '') + ' GB';
        }

        function limit(name) {
            const value = Number(zone.dataset[name]);
            return value > 0 ? value : Infinity;
        }

        function storedSize(bytes) {
            const chunks = Math.max(1, Math.ceil(bytes / limit('chunk')));
            return bytes + (Number(zone.dataset.header) || 0) + (Number(zone.dataset.tag) || 0) * chunks;
        }

        function review(files) {
            const list = Array.from(files);
            const maxFile = limit('maxFile');
            const tooBig = list.filter(function (file) { return file.size > maxFile; });
            if (tooBig.length > 0) {
                return tooBig.map(function (file) {
                    return file.name + ' is ' + formatSize(file.size) + '. The largest file this server accepts is ' + formatSize(maxFile) + '.';
                }).join('\n');
            }
            if (list.length > limit('maxCount')) {
                return 'You can upload up to ' + limit('maxCount') + ' files at a time.';
            }
            const free = zone.dataset.free === undefined ? Infinity : Number(zone.dataset.free);
            const needed = list.reduce(function (sum, file) { return sum + storedSize(file.size); }, 0);
            if (needed > free) {
                const what = list.length === 1 ? list[0].name + ' is ' + formatSize(list[0].size) : 'These files need ' + formatSize(needed);
                const trash = Number(zone.dataset.trash) > 0 ? ' Files in Trash count toward your storage.' : '';
                return what + ', but you have ' + formatSize(free) + ' free.' + trash;
            }
            const total = list.reduce(function (sum, file) { return sum + file.size; }, 0);
            if (total > limit('maxRequest')) {
                return 'Those files total ' + formatSize(total) + '. Upload at most ' + formatSize(limit('maxRequest')) + ' at a time.';
            }
            return '';
        }

        function upload(files) {
            if (busy || files.length === 0) return;
            const problem = review(files);
            if (problem) {
                error.textContent = problem;
                input.value = '';
                return;
            }
            busy = true;
            pick.disabled = true;
            error.textContent = '';
            const data = new FormData();
            for (const file of files) data.append('file_upload[]', file);
            data.append('csrf', document.getElementById('csrfToken').value);
            data.append('action', 'upload');
            label.textContent = files.length === 1 ? 'Uploading ' + files[0].name : 'Uploading ' + files.length + ' files';
            bar.value = 0;
            pct.textContent = '0%';
            progress.hidden = false;

            const request = new XMLHttpRequest();
            request.open('POST', 'dashboard.php');
            request.setRequestHeader('X-Requested-With', 'XMLHttpRequest');
            request.upload.onprogress = function (event) {
                if (!event.lengthComputable) return;
                const value = Math.round(event.loaded / event.total * 100);
                bar.value = value;
                pct.textContent = value + '%';
            };
            request.onload = function () {
                let result = {};
                try { result = JSON.parse(request.responseText); } catch (e) {}
                if (result.ok || result.saved > 0) {
                    window.location.reload();
                    return;
                }
                finish((result.errors || []).map(function (item) { return item.message; }).join('\n') || 'Upload failed. Please try again.');
            };
            request.onerror = function () { finish('Upload failed. Check your connection and try again.'); };
            request.send(data);
        }

        pick.addEventListener('click', function () { input.click(); });
        input.addEventListener('change', function () { upload(input.files); });
        ['dragenter', 'dragover'].forEach(function (name) {
            zone.addEventListener(name, function (event) { event.preventDefault(); zone.classList.add('over'); });
        });
        ['dragleave', 'drop'].forEach(function (name) {
            zone.addEventListener(name, function (event) { event.preventDefault(); zone.classList.remove('over'); });
        });
        zone.addEventListener('drop', function (event) { upload(event.dataTransfer.files); });
    }
})();
