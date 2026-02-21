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
