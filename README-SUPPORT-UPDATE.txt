SUPPORT UPDATE - two separate flows
====================================
1) TICKETS (app: lock-screen help icon, or Settings -> Support)  | admin: "Tickets"
   - One ticket is handled at a time (admin can allow 1-5 at once: "At once" box).
   - New tickets wait in a queue. The customer sees "You are number N", the estimated wait and can cancel.
   - Closing a ticket ("Close & next") opens the next one by itself. "Open now" skips the queue.
   - Estimated wait = average handling time of the last 20 tickets x place in line (10 min until there is data).
2) LIVE CHAT (app: Settings -> Live chat)                          | admin: "Live chat"
   - Real time, WhatsApp style (bubbles, ticks, blue ticks when read, typing..., online status, photos).
   - A few customers: connected at once. When all slots are busy ("Chats served at once", default 3) they wait
     in a queue with position + estimated wait.
   - Admin: 3 columns (chat list | conversation | customer + KEY panel). "Full view" button = full screen (Esc exits).
   - Key panel: extend, new key, send key again, authorize this phone, reset phones, expire/restore, sign out a phone.
DEPLOY: copy worker.js to the Worker as usual (node build.js is already done). The database upgrades itself.
