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

        // Confirm before submitting Kill Selected
        if (killBtn) {
            killBtn.addEventListener('click', function(e) {
                var checked = form.querySelectorAll('.' + targetClass + ':checked');
                if (checked.length === 0) {
                    e.preventDefault();
                    return;
                }
                if (!confirm('Kill ' + checked.length + ' selected?')) {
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
