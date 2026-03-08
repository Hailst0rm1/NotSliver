/* NotSliver - Minimal JS helpers */

// Auto-dismiss notifications after 5 seconds
document.addEventListener('DOMContentLoaded', function() {
    const notifications = document.querySelectorAll('.notification');
    notifications.forEach(function(notif) {
        notif.classList.add('show');
        setTimeout(function() {
            notif.classList.remove('show');
            setTimeout(function() { notif.remove(); }, 300);
        }, 5000);
    });
});

// HTMX event: show loading indicator on long requests
document.body.addEventListener('htmx:beforeRequest', function(evt) {
    var target = evt.detail.target;
    if (target && target.classList) {
        target.classList.add('htmx-loading');
    }
});

document.body.addEventListener('htmx:afterRequest', function(evt) {
    var target = evt.detail.target;
    if (target && target.classList) {
        target.classList.remove('htmx-loading');
    }
});

// HTMX: show server errors in the target element
document.body.addEventListener('htmx:responseError', function(evt) {
    var target = evt.detail.target;
    if (target) {
        target.innerHTML = '<div class="notification notification-error">Server error: ' +
            evt.detail.xhr.status + ' ' + evt.detail.xhr.statusText + '</div>';
    }
});

document.body.addEventListener('htmx:sendError', function(evt) {
    var target = evt.detail.target;
    if (target) {
        target.innerHTML = '<div class="notification notification-error">Network error: could not reach server</div>';
    }
});

// Bulk select: select-all checkbox toggles row checkboxes and updates Kill Selected button
function initBulkSelects(root) {
    var selectAlls = (root || document).querySelectorAll('.bulk-select-all');
    selectAlls.forEach(function(selectAll) {
        var targetClass = selectAll.getAttribute('data-target');
        var form = selectAll.closest('form');
        if (!form) return;
        var killBtn = form.querySelector('.bulk-kill-selected');

        function updateKillBtn() {
            var checked = form.querySelectorAll('.' + targetClass + ':checked');
            if (killBtn) killBtn.disabled = checked.length === 0;
        }

        selectAll.addEventListener('change', function() {
            var boxes = form.querySelectorAll('.' + targetClass);
            boxes.forEach(function(cb) { cb.checked = selectAll.checked; });
            updateKillBtn();
        });

        form.addEventListener('change', function(e) {
            if (e.target.classList.contains(targetClass)) {
                var boxes = form.querySelectorAll('.' + targetClass);
                var allChecked = Array.prototype.every.call(boxes, function(cb) { return cb.checked; });
                selectAll.checked = allChecked;
                updateKillBtn();
            }
        });

        // Confirm before submitting bulk action
        if (killBtn) {
            killBtn.addEventListener('click', function(e) {
                var checked = form.querySelectorAll('.' + targetClass + ':checked');
                if (checked.length === 0) {
                    e.preventDefault();
                    return;
                }
                var action = killBtn.textContent.trim().replace(' Selected', '');
                if (!confirm(action + ' ' + checked.length + ' selected?')) {
                    e.preventDefault();
                }
            });
        }
    });
}

document.addEventListener('DOMContentLoaded', function() { initBulkSelects(); });

// Re-init bulk selects after HTMX swaps (tables auto-refresh)
document.body.addEventListener('htmx:afterSwap', function(evt) {
    initBulkSelects(evt.detail.target);

    // Auto-scroll operation output and log panels to bottom on new content
    var target = evt.detail.target;
    if (target && target.classList && target.classList.contains('op-output-content')) {
        target.scrollTop = target.scrollHeight;
    }
    if (target && target.classList && target.classList.contains('op-log')) {
        target.scrollTop = target.scrollHeight;
    }
});

// Operations: conditional param visibility (show_if) and dynamic defaults
document.addEventListener('DOMContentLoaded', function() {
    function updateConditionalParams(container) {
        var groups = container.querySelectorAll('[data-show-if]');
        groups.forEach(function(group) {
            var showIf = JSON.parse(group.getAttribute('data-show-if'));
            var prefix = group.getAttribute('data-action-prefix');
            var visible = true;
            for (var paramName in showIf) {
                var allowedValues = showIf[paramName];
                var driver = container.querySelector('[name="' + prefix + paramName + '"]');
                if (driver) {
                    // Checkboxes: use checked state ("on"/"off"), not .value (always "on")
                    var driverValue = (driver.type === 'checkbox')
                        ? (driver.checked ? 'on' : 'off')
                        : driver.value;
                    visible = allowedValues.indexOf(driverValue) !== -1;
                }
            }
            group.style.display = visible ? '' : 'none';
            // Disable hidden inputs so they don't submit
            var inputs = group.querySelectorAll('input, select, textarea');
            inputs.forEach(function(inp) { inp.disabled = !visible; });
        });
    }

    function updateDynamicDefaults(container) {
        var fields = container.querySelectorAll('[data-dynamic-default]');
        fields.forEach(function(field) {
            var dynDef = JSON.parse(field.getAttribute('data-dynamic-default'));
            var prefix = field.closest('[data-action-prefix]');
            if (!prefix) {
                // Find the prefix from any sibling show_if element, or derive from field name
                var fieldName = field.name || '';
                var parts = fieldName.split('__');
                if (parts.length >= 3) {
                    var actionId = parts[1];
                    // Find which driver key maps to our dynamic_default
                    for (var driverParam in dynDef) {
                        // driverParam is a value not a param name; we need the select that drives this
                        break;
                    }
                }
            }
            // Find the driving select by looking for selects whose option values match dynDef keys
            var actionParams = field.closest('.action-params');
            if (!actionParams) return;
            var selects = actionParams.querySelectorAll('select.param-driver');
            selects.forEach(function(sel) {
                if (dynDef[sel.value] !== undefined) {
                    // Only update if the field is empty or matches a previous dynamic default
                    var currentVal = field.value;
                    var isDynamic = !currentVal;
                    for (var k in dynDef) {
                        if (currentVal === dynDef[k]) { isDynamic = true; break; }
                    }
                    if (isDynamic || currentVal === '') {
                        field.value = dynDef[sel.value];
                    }
                }
            });
        });
    }

    // Wire up change listeners on param-driver selects and checkboxes
    document.querySelectorAll('.action-params').forEach(function(container) {
        updateConditionalParams(container);
        updateDynamicDefaults(container);
        container.addEventListener('change', function(e) {
            if (e.target.classList.contains('param-driver') || e.target.type === 'checkbox') {
                updateConditionalParams(container);
                updateDynamicDefaults(container);
            }
        });
    });
});

// Operations: detect target type from select option data-type attribute
document.addEventListener('DOMContentLoaded', function() {
    var targetSelect = document.getElementById('target-select');
    var targetType = document.getElementById('target-type');
    if (targetSelect && targetType) {
        targetSelect.addEventListener('change', function() {
            var selected = targetSelect.options[targetSelect.selectedIndex];
            var type = selected ? selected.getAttribute('data-type') : 'session';
            targetType.value = type || 'session';
        });
    }
});

// Results: hidden form for rename and single-delete (outside the bulk-delete form)
document.addEventListener('DOMContentLoaded', function() {
    // Hidden form for rename
    var renameForm = document.createElement('form');
    renameForm.method = 'POST';
    renameForm.style.display = 'none';
    var renameInput = document.createElement('input');
    renameInput.type = 'hidden';
    renameInput.name = 'name';
    renameForm.appendChild(renameInput);
    document.body.appendChild(renameForm);

    // Hidden form for single-item delete
    var deleteForm = document.createElement('form');
    deleteForm.method = 'POST';
    deleteForm.action = '/results/delete';
    deleteForm.style.display = 'none';
    var deleteInput = document.createElement('input');
    deleteInput.type = 'hidden';
    deleteInput.name = 'loot_ids';
    deleteForm.appendChild(deleteInput);
    document.body.appendChild(deleteForm);

    // Inline rename
    document.querySelectorAll('.loot-rename-btn').forEach(function(btn) {
        btn.addEventListener('click', function(e) {
            e.preventDefault();
            var cell = btn.closest('td[data-loot-id]');
            if (!cell) return;
            var lootId = cell.getAttribute('data-loot-id');
            var inner = cell.querySelector('.loot-name-inner');
            var display = cell.querySelector('.loot-name-display');
            var currentName = display.textContent.trim();

            var wrapper = document.createElement('div');
            wrapper.className = 'loot-rename-form';

            var input = document.createElement('input');
            input.type = 'text';
            input.value = currentName;
            input.className = 'form-input form-input-sm';

            var saveBtn = document.createElement('button');
            saveBtn.type = 'button';
            saveBtn.className = 'btn btn-success btn-sm';
            saveBtn.textContent = 'Save';
            saveBtn.addEventListener('click', function() {
                if (input.value.trim()) {
                    renameForm.action = '/results/rename/' + lootId;
                    renameInput.value = input.value.trim();
                    renameForm.submit();
                }
            });

            var cancelBtn = document.createElement('button');
            cancelBtn.type = 'button';
            cancelBtn.className = 'btn btn-secondary btn-sm';
            cancelBtn.textContent = 'Cancel';
            cancelBtn.addEventListener('click', function() {
                cell.innerHTML = '';
                cell.appendChild(inner);
            });

            input.addEventListener('keydown', function(ev) {
                if (ev.key === 'Enter') { ev.preventDefault(); saveBtn.click(); }
                else if (ev.key === 'Escape') { cancelBtn.click(); }
            });

            wrapper.appendChild(input);
            wrapper.appendChild(saveBtn);
            wrapper.appendChild(cancelBtn);

            cell.innerHTML = '';
            cell.appendChild(wrapper);
            input.focus();
            input.select();
        });
    });

    // Per-row delete
    document.querySelectorAll('.loot-delete-btn').forEach(function(btn) {
        btn.addEventListener('click', function(e) {
            e.preventDefault();
            var lootId = btn.getAttribute('data-loot-id');
            if (!confirm('Delete this result?')) return;
            deleteInput.value = lootId;
            deleteForm.submit();
        });
    });
});

// Engagement dropdown toggle
document.addEventListener('DOMContentLoaded', function() {
    var toggle = document.querySelector('.engagement-toggle');
    if (!toggle) return;
    var dropdown = toggle.closest('.engagement-dropdown');

    toggle.addEventListener('click', function(e) {
        e.stopPropagation();
        dropdown.classList.toggle('open');
    });

    document.addEventListener('click', function(e) {
        if (!dropdown.contains(e.target)) {
            dropdown.classList.remove('open');
        }
    });
});

// Enumeration: intercept JSON file tree responses and render as HTML
document.body.addEventListener('htmx:beforeSwap', function(evt) {
    var target = evt.detail.target;
    if (!target || !target.id) return;

    var xhr = evt.detail.xhr;
    var contentType = xhr.getResponseHeader('Content-Type') || '';
    if (contentType.indexOf('application/json') === -1) return;

    try {
        var data = JSON.parse(xhr.responseText);
        if (target.id.startsWith('file-tree-')) {
            var scanId = target.id.replace('file-tree-', '');
            evt.detail.serverResponse = renderFileTree(data, scanId);
        } else if (target.id.startsWith('scans-view-')) {
            var scanId = target.id.replace('scans-view-', '');
            evt.detail.serverResponse = renderScansView(data, scanId);
        }
    } catch (e) {
        // Not JSON or parse error, let HTMX handle normally
    }
});

// --- Full tree view ---

function renderFileTree(entries, scanId) {
    if (!entries || entries.length === 0) {
        return '<span class="text-muted">No output files yet.</span>';
    }
    return '<ul class="file-tree-list">' + renderEntries(entries, scanId) + '</ul>';
}

function renderEntries(entries, scanId) {
    var html = '';
    for (var i = 0; i < entries.length; i++) {
        var entry = entries[i];
        if (entry.type === 'dir') {
            html += '<li class="file-tree-dir">';
            html += '<span class="file-tree-toggle" onclick="this.parentElement.classList.toggle(\'collapsed\')">';
            html += '<span class="file-tree-icon">&#9660;</span> ' + escapeHtml(entry.name) + '/</span>';
            if (entry.children && entry.children.length > 0) {
                html += '<ul class="file-tree-list">' + renderEntries(entry.children, scanId) + '</ul>';
            }
            html += '</li>';
        } else {
            html += '<li class="file-tree-file">';
            html += '<a href="#" class="file-tree-link" onclick="loadFileContent(\'' +
                scanId + '\', \'' + escapeAttr(entry.path) + '\'); return false;">';
            html += escapeHtml(entry.name) + '</a>';
            html += '<span class="file-tree-size">' + formatSize(entry.size) + '</span>';
            html += '</li>';
        }
    }
    return html;
}

// --- Scans view (simplified) ---

function renderScansView(hosts, scanId) {
    if (!hosts || hosts.length === 0) {
        return '<span class="text-muted">No scan results yet.</span>';
    }
    var html = '';
    for (var h = 0; h < hosts.length; h++) {
        var host = hosts[h];
        html += '<div class="scans-host">';
        html += '<div class="scans-host-header">' + escapeHtml(host.name) + '</div>';
        html += '<ul class="scans-list">';
        for (var c = 0; c < host.children.length; c++) {
            var entry = host.children[c];
            if (entry.type === 'file') {
                html += renderScansFile(entry, scanId);
            } else if (entry.type === 'port') {
                html += '<li class="scans-port">';
                html += '<span class="scans-port-toggle" onclick="this.parentElement.classList.toggle(\'collapsed\')">';
                html += '<span class="file-tree-icon">&#9660;</span> ';
                html += '<span class="scans-port-proto scans-proto-' + entry.proto + '">' + entry.proto + '</span>';
                html += '<span class="scans-port-num">' + entry.port + '</span>';
                html += '</span>';
                if (entry.children && entry.children.length > 0) {
                    html += '<ul class="scans-port-files">';
                    for (var f = 0; f < entry.children.length; f++) {
                        html += renderScansFile(entry.children[f], scanId);
                    }
                    html += '</ul>';
                }
                html += '</li>';
            }
        }
        html += '</ul></div>';
    }
    return html;
}

function renderScansFile(file, scanId) {
    var starred = file.starred ? ' starred' : '';
    var html = '<li class="scans-file' + starred + '">';
    html += '<span class="scans-star" data-scan="' + scanId + '" data-path="' + escapeAttr(file.path) + '" onclick="toggleStar(this)">' +
        (file.starred ? '&#9733;' : '&#9734;') + '</span>';
    html += '<a href="#" class="scans-file-link" onclick="loadFileContent(\'' +
        scanId + '\', \'' + escapeAttr(file.path) + '\'); return false;">';
    html += escapeHtml(file.name) + '</a>';
    html += '<span class="file-tree-size">' + formatSize(file.size) + '</span>';
    html += '</li>';
    return html;
}

function toggleStar(el) {
    var scanId = el.getAttribute('data-scan');
    var path = el.getAttribute('data-path');
    var li = el.closest('.scans-file');
    var isStarred = li.classList.contains('starred');
    var method = isStarred ? 'DELETE' : 'POST';

    fetch('/api/enumeration/' + scanId + '/star', {
        method: method,
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({path: path})
    })
    .then(function(resp) {
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return resp.json();
    })
    .then(function(data) {
        if (data.starred) {
            li.classList.add('starred');
            el.innerHTML = '&#9733;';
        } else {
            li.classList.remove('starred');
            el.innerHTML = '&#9734;';
        }
    })
    .catch(function(err) {
        // Silently fail - star toggle is non-critical
    });
}

// --- Shared: file content loader ---

function loadFileContent(scanId, path) {
    var viewer = document.getElementById('file-viewer-' + scanId);
    if (!viewer) return;

    viewer.style.display = '';
    viewer.innerHTML = '<span class="text-muted">Loading...</span>';

    fetch('/api/enumeration/' + scanId + '/file?path=' + encodeURIComponent(path))
        .then(function(resp) {
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            return resp.json();
        })
        .then(function(data) {
            var header = '<div class="file-viewer-header">' +
                '<strong>' + escapeHtml(data.path) + '</strong>' +
                '<span class="text-muted">' + formatSize(data.size) + '</span>' +
                '<button type="button" class="btn btn-secondary btn-sm" onclick="this.closest(\'.file-viewer\').style.display=\'none\'">Close</button>' +
                '</div>';
            var content = '<pre class="file-viewer-content">' + escapeHtml(data.content) + '</pre>';
            viewer.innerHTML = header + content;
        })
        .catch(function(err) {
            viewer.innerHTML = '<div class="notification notification-error">Failed to load file: ' + escapeHtml(err.message) + '</div>';
        });
}

// --- File browser view switching ---

function switchFileView(scanId, view) {
    var scansPanel = document.getElementById('scans-view-' + scanId);
    var treePanel = document.getElementById('file-tree-' + scanId);
    var scansTab = document.getElementById('fv-tab-scans-' + scanId);
    var treeTab = document.getElementById('fv-tab-tree-' + scanId);

    if (view === 'tree') {
        if (scansPanel) scansPanel.style.display = 'none';
        if (treePanel) treePanel.style.display = '';
        if (scansTab) scansTab.classList.remove('active');
        if (treeTab) treeTab.classList.add('active');
    } else {
        if (treePanel) treePanel.style.display = 'none';
        if (scansPanel) scansPanel.style.display = '';
        if (treeTab) treeTab.classList.remove('active');
        if (scansTab) scansTab.classList.add('active');
    }
}

function formatSize(bytes) {
    if (bytes === 0) return '0 B';
    if (bytes === undefined || bytes === null) return '';
    var units = ['B', 'KB', 'MB', 'GB'];
    var i = 0;
    var size = bytes;
    while (size >= 1024 && i < units.length - 1) {
        size /= 1024;
        i++;
    }
    return (i === 0 ? size : size.toFixed(1)) + ' ' + units[i];
}

function escapeHtml(str) {
    if (!str) return '';
    var div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

function escapeAttr(str) {
    return str.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

/* ── Operations: Action Queue with drag-and-drop reordering ── */
document.addEventListener('DOMContentLoaded', function() {
    var queuePanel = document.getElementById('action-queue-panel');
    var queueList = document.getElementById('action-queue-list');
    var hiddenContainer = document.getElementById('action-queue-hidden-inputs');
    var queueCount = document.getElementById('action-queue-count');
    var clearBtn = document.getElementById('action-queue-clear');

    if (!queuePanel) return;

    var QUEUE_KEY = 'notsliver_action_queue';

    function saveQueue() {
        try { sessionStorage.setItem(QUEUE_KEY, JSON.stringify(actionQueue)); } catch(e) {}
    }

    // Restore queue from sessionStorage
    var actionQueue = [];
    try {
        var saved = sessionStorage.getItem(QUEUE_KEY);
        if (saved) actionQueue = JSON.parse(saved);
    } catch(e) { actionQueue = []; }

    // Re-check checkboxes and prune any queue entries whose action no longer exists on the page
    var validQueue = [];
    for (var k = 0; k < actionQueue.length; k++) {
        var cb = document.querySelector('.action-pick-cb[value="' + actionQueue[k].id + '"]');
        if (cb) {
            cb.checked = true;
            validQueue.push(actionQueue[k]);
        }
    }
    actionQueue = validQueue;

    function renderQueue() {
        queuePanel.style.display = actionQueue.length > 0 ? '' : 'none';

        // Visible list
        queueList.innerHTML = '';
        for (var i = 0; i < actionQueue.length; i++) {
            var item = actionQueue[i];
            var div = document.createElement('div');
            div.className = 'action-queue-item';
            div.setAttribute('draggable', 'true');
            div.setAttribute('data-queue-id', item.id);

            var grip = document.createElement('span');
            grip.className = 'action-queue-grip';
            grip.textContent = '\u2261';

            var num = document.createElement('span');
            num.className = 'action-queue-num';
            num.textContent = (i + 1) + '.';

            var name = document.createElement('span');
            name.className = 'action-queue-name';
            name.textContent = item.name;

            var removeBtn = document.createElement('button');
            removeBtn.type = 'button';
            removeBtn.className = 'action-queue-remove';
            removeBtn.textContent = '\u00d7';
            removeBtn.setAttribute('data-remove-id', item.id);

            div.appendChild(grip);
            div.appendChild(num);
            div.appendChild(name);
            div.appendChild(removeBtn);
            queueList.appendChild(div);
        }

        // Hidden inputs for form submission (in queue order)
        hiddenContainer.innerHTML = '';
        for (var j = 0; j < actionQueue.length; j++) {
            var input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'action_ids';
            input.value = actionQueue[j].id;
            hiddenContainer.appendChild(input);
        }

        queueCount.textContent = actionQueue.length + ' action' +
            (actionQueue.length !== 1 ? 's' : '') + ' queued';

        saveQueue();
    }

    // Render restored queue on page load
    renderQueue();

    // Checkbox toggle → add/remove from queue
    document.addEventListener('change', function(e) {
        if (!e.target.classList.contains('action-pick-cb')) return;
        var cb = e.target;
        var id = cb.value;
        var name = cb.getAttribute('data-action-name');

        if (cb.checked) {
            var found = false;
            for (var i = 0; i < actionQueue.length; i++) {
                if (actionQueue[i].id === id) { found = true; break; }
            }
            if (!found) actionQueue.push({id: id, name: name});
        } else {
            actionQueue = actionQueue.filter(function(a) { return a.id !== id; });
        }
        renderQueue();
    });

    // Remove button (delegated)
    queueList.addEventListener('click', function(e) {
        var removeId = e.target.getAttribute('data-remove-id');
        if (!removeId) return;
        actionQueue = actionQueue.filter(function(a) { return a.id !== removeId; });
        var cb = document.querySelector('.action-pick-cb[value="' + removeId + '"]');
        if (cb) cb.checked = false;
        renderQueue();
    });

    // Clear all
    clearBtn.addEventListener('click', function() {
        actionQueue = [];
        document.querySelectorAll('.action-pick-cb:checked').forEach(function(cb) {
            cb.checked = false;
        });
        renderQueue();
    });

    // ── Drag and Drop ──
    var dragSrcEl = null;

    queueList.addEventListener('dragstart', function(e) {
        var item = e.target.closest('.action-queue-item');
        if (!item) return;
        dragSrcEl = item;
        item.classList.add('action-queue-dragging');
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/plain', item.getAttribute('data-queue-id'));
    });

    queueList.addEventListener('dragover', function(e) {
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
        var target = e.target.closest('.action-queue-item');
        if (!target || target === dragSrcEl) return;

        var rect = target.getBoundingClientRect();
        var midY = rect.top + rect.height / 2;
        if (e.clientY < midY) {
            queueList.insertBefore(dragSrcEl, target);
        } else {
            queueList.insertBefore(dragSrcEl, target.nextSibling);
        }
    });

    queueList.addEventListener('dragend', function() {
        if (dragSrcEl) dragSrcEl.classList.remove('action-queue-dragging');
        dragSrcEl = null;

        // Rebuild actionQueue from current DOM order
        var items = queueList.querySelectorAll('.action-queue-item');
        var newQueue = [];
        items.forEach(function(el) {
            var qid = el.getAttribute('data-queue-id');
            for (var i = 0; i < actionQueue.length; i++) {
                if (actionQueue[i].id === qid) {
                    newQueue.push(actionQueue[i]);
                    break;
                }
            }
        });
        actionQueue = newQueue;
        renderQueue();
    });
});
