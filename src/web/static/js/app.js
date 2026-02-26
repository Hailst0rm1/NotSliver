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
