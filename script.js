// Mobile Navigation Toggle
const hamburger = document.querySelector('.hamburger');
const navMenu = document.querySelector('.nav-menu');
const navBackdrop = document.querySelector('.nav-backdrop');

function openNav() {
  navMenu?.classList.add('active');
  hamburger?.classList.add('active');
  navBackdrop?.classList.add('visible');
  document.body.style.overflow = 'hidden';
}

function closeNav() {
  navMenu?.classList.remove('active');
  hamburger?.classList.remove('active');
  navBackdrop?.classList.remove('visible');
  document.body.style.overflow = '';
}

hamburger?.addEventListener('click', () => {
  if (navMenu?.classList.contains('active')) closeNav();
  else openNav();
});

navBackdrop?.addEventListener('click', closeNav);

// Fetch and display notices
const API_URL = window.ENV?.API_URL || 'https://bncc-s1ml.onrender.com';

async function loadNotices() {
  const container = document.getElementById('notices-container');
  if (!container) return;

  try {
    const res = await fetch(API_URL + '/notices');
    const data = await res.json();

    if (data.notices && data.notices.length > 0) {
      container.innerHTML = data.notices.map(notice => formatNotice(notice)).join('');
    } else {
      container.innerHTML = `
        <div class="notice-placeholder scroll-reveal-up">
          <div class="notice-item">
            <h4>No Notices Available</h4>
            <p>Check back later for updates from BMARPC Air Wing administration.</p>
          </div>
        </div>
      `;
    }
    // Cards/placeholder are injected after the page-load observer was built,
    // so they still sit at opacity:0 until observed. Re-observe the dynamic ones.
    container.querySelectorAll('.scroll-reveal, .scroll-reveal-up').forEach(el => {
      scrollRevealObserver.observe(el);
    });
  } catch (e) {
    container.innerHTML = `
      <div class="notice-placeholder scroll-reveal-up">
        <div class="notice-item">
          <h4>Error Loading Notices</h4>
          <p>Unable to load notifications. Please check your connection.</p>
        </div>
      </div>
    `;
    container.querySelectorAll('.scroll-reveal, .scroll-reveal-up').forEach(el => {
      scrollRevealObserver.observe(el);
    });
  }
}

// Make a (possibly relative) image URL renderable from the site host.
// Notice images live on the API server's local /uploads dir, so relative
// paths must be prefixed with API_URL to load on Netlify.
function absImgUrl(url) {
  if (!url) return '';
  if (/^https?:\/\//i.test(url) || url.startsWith('data:') || url.startsWith('blob:')) return url;
  return API_URL + (url.startsWith('/') ? url : '/' + url);
}

function formatNotice(notice) {
  const d = new Date(notice.createdAt);
  const day = String(d.getDate());
  const month = d.toLocaleDateString('en-US', { month: 'short' });
  const year = d.getFullYear();

  let cardClass = 'notice-routine';
  let typeClass = 'general';
  let typeLabel = 'General';
  if (notice.type === 'urgent') {
    cardClass = 'notice-urgent';
    typeClass = 'urgent';
    typeLabel = 'Urgent';
  } else if (notice.type === 'upcoming') {
    typeClass = 'training';
    typeLabel = 'Training';
  }

  const imgSrc = absImgUrl(notice.imageUrl);

  return `
    <div class="notice-card ${cardClass} scroll-reveal">
      <div class="notice-date-badge" aria-label="${day} ${month} ${year}">
        <span class="day">${day}</span>
        <span class="month">${month} ${year}</span>
      </div>
      <div class="notice-card-body">
        <span class="notice-category ${typeClass}">${typeLabel}</span>
        <h3 class="notice-title">${notice.title}</h3>
        <p class="notice-desc">${notice.content}</p>
        ${imgSrc ? `<img src="${imgSrc}" alt="${notice.title}">` : ''}
      </div>
    </div>
  `;
}

loadNotices();

// "View All Notices" — smooth-scroll back to the top of the notice list
document.getElementById('viewAllNotices')?.addEventListener('click', () => {
  document.getElementById('notices-container')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
});

// Close nav when clicking a link
document.querySelectorAll('.nav-menu a').forEach(link => {
  link.addEventListener('click', closeNav);
});

// Active nav on scroll
const sections = document.querySelectorAll('section[id]');
const navLinks = document.querySelectorAll('.nav-menu a');

window.addEventListener('scroll', () => {
  let current = '';
  sections.forEach(section => {
    const sectionTop = section.offsetTop - 120;
    if (scrollY >= sectionTop) current = section.getAttribute('id');
  });
  navLinks.forEach(link => {
    if (link.getAttribute('href') === `#${current}`) {
      navLinks.forEach(l => l.classList.remove('active'));
      link.classList.add('active');
    }
  });
});

// Enrollment Form Submission (Cadet Enlistment Inquiry)
const enrollForm = document.getElementById('enrollForm');
const formResponse = document.getElementById('formResponse');

enrollForm?.addEventListener('submit', async (e) => {
  e.preventDefault();

  const submitBtn = enrollForm.querySelector('button[type="submit"]');
  const originalText = submitBtn.textContent;
  submitBtn.textContent = 'Submitting Application...';
  submitBtn.disabled = true;

  // Turnstile verification
  const turnstileToken = document.querySelector('input[name="cf-turnstile-response"]')?.value;
  if (!turnstileToken) {
    formResponse.innerHTML = '<span style="color:#c62828;">⚠️ Please complete the CAPTCHA verification.</span>';
    submitBtn.textContent = originalText;
    submitBtn.disabled = false;
    return;
  }

  // Get form data
  const fullName = document.getElementById('fullName').value.trim();
  const classSection = document.getElementById('cadetClass').value.trim();
  const email = document.getElementById('email').value.trim();
  const whatsapp = document.getElementById('phone').value.trim();
  const motivation = document.getElementById('message').value.trim();

  // Inline validation
  if (!fullName || !classSection || !email || !whatsapp || !motivation) {
    formResponse.innerHTML = '<span style="color:#c62828;">⚠️ All fields are required.</span>';
    submitBtn.textContent = originalText;
    submitBtn.disabled = false;
    return;
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    formResponse.innerHTML = '<span style="color:#c62828;">⚠️ Invalid email format.</span>';
    submitBtn.textContent = originalText;
    submitBtn.disabled = false;
    return;
  }

  try {
    const res = await fetch(API_URL + '/api/enlistment-inquiries', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ full_name: fullName, class_section: classSection, email, whatsapp, motivation, turnstileToken }),
    });

    const data = await res.json();

    if (!res.ok) {
      if (window.turnstile) window.turnstile.reset();
      throw new Error(data.error || 'Submission failed');
    }

    // BNCC-themed success message with call link
    formResponse.innerHTML = `
      <span style="color:#2e7d32;">✅ Enlistment inquiry submitted successfully! The Platoon Commander will review and contact you soon.</span><br>
      <small>For urgent queries, call <a href="tel:01897268303" style="color:#1565c0; text-decoration:underline;">01897268303</a> (Abrar Ahnaf Rhyme, In-Charge).</small>
    `;
    enrollForm.reset();
  } catch (err) {
    console.error('Form submission failed:', err);
    formResponse.innerHTML = `<span style="color:#c62828;">⚠️ ${err.message}</span>`;
  } finally {
    submitBtn.textContent = originalText;
    submitBtn.disabled = false;
    setTimeout(() => { formResponse.innerHTML = ''; }, 8000);
  }
});

// File-input filename display for admin.html
document.querySelectorAll('input[type="file"]').forEach(input => {
  const label = input.closest('.file-upload')?.querySelector('.file-upload-btn')
    || input.parentElement?.querySelector('label');
  if (!label) return;
  input.addEventListener('change', () => {
    label.innerHTML = input.files.length
      ? `<i class="fas fa-file-image"></i> ${input.files[0].name}`
      : `<i class="fas fa-upload"></i> Choose Image`;
  });
});

// Smooth scroll for anchor links
document.querySelectorAll('a[href^="#"]').forEach(anchor => {
  anchor.addEventListener('click', function(e) {
    const targetId = this.getAttribute('href');
    if (targetId === '#') return;
    const target = document.querySelector(targetId);
    if (target) {
      e.preventDefault();
      target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  });
});

// Scroll reveal animation using Intersection Observer
const scrollRevealObserver = new IntersectionObserver((entries) => {
  entries.forEach(entry => {
    if (entry.isIntersecting) {
      entry.target.classList.add('visible');
    }
  });
}, { threshold: 0.15 });

const scrollRevealElements = document.querySelectorAll('.scroll-reveal, .scroll-reveal-up');
scrollRevealElements.forEach(el => {
  scrollRevealObserver.observe(el);
});

// Legacy scroll reveal for elements using opacity/transform (CSS transition-based)
const legacyObserverOptions = { threshold: 0.1, rootMargin: '0px 0px -50px 0px' };
const legacyObserver = new IntersectionObserver((entries) => {
  entries.forEach(entry => {
    if (entry.isIntersecting) {
      entry.target.style.opacity = '1';
      entry.target.style.transform = 'translateY(0)';
    }
  });
}, legacyObserverOptions);

document.querySelectorAll('.card, .leader-card, .gallery-item, .stat-box, .feature-item, .rank-box, .card-sm').forEach(el => {
  el.style.opacity = '0';
  el.style.transform = 'translateY(25px)';
  el.style.transition = 'opacity 0.6s ease, transform 0.6s ease';
  legacyObserver.observe(el);
});

// Section header reveal on scroll
const sectionHeaders = document.querySelectorAll('.section-header');
const headerObserver = new IntersectionObserver((entries) => {
  entries.forEach(entry => {
    if (entry.isIntersecting) {
      entry.target.classList.add('visible');
    }
  });
}, { threshold: 0.2 });

sectionHeaders.forEach(header => {
  headerObserver.observe(header);
});

// Staggered gallery animations (CSS handles delays)
window.addEventListener('load', () => {
  setTimeout(() => {
    const galleryItems = document.querySelectorAll('.gallery-item');
    galleryItems.forEach((el, index) => {
      el.style.animationDelay = `${0.1 + (index * 0.05)}s`;
    });
  }, 100);
});

// Mobile gallery carousel: seamless infinite loop with auto-play (forward-only navigation)
(function() {
  const galleryGrid = document.querySelector('.gallery-grid');
  if (!galleryGrid) return;

  // Only activate on mobile (matches CSS media query)
  const isMobile = () => window.matchMedia('(max-width: 768px)').matches;
  if (!isMobile()) return;

  // Store original items in array for reference
  const originalItems = Array.from(galleryGrid.querySelectorAll('.gallery-item'));
  const totalOriginalItems = originalItems.length;
  if (totalOriginalItems === 0) return;

  // Clone items for seamless infinite loop
  // Strategy: Prepend clones at start, append clones at end
  // DOM structure becomes: [clone0, clone1, ..., cloneN-1, item0, item1, ..., itemN-1, clone0, clone1, ..., cloneN-1]
  // Start at index = totalOriginalItems (first original item)
  // Scroll forward through originals (index totalOriginalItems to 2*totalOriginalItems - 1)
  // When reaching end, jump to index = totalOriginalItems (first original) - NO backward scroll!

  // Clone items at the END
  originalItems.forEach(item => {
    const clone = item.cloneNode(true);
    galleryGrid.appendChild(clone);
  });

  // Clone items at the START (prepend)
  const clonesAtStart = [];
  originalItems.forEach(item => {
    const clone = item.cloneNode(true);
    galleryGrid.insertBefore(clone, galleryGrid.firstChild);
    clonesAtStart.push(clone);
  });

  let currentIndex = totalOriginalItems; // Start at first original item (after prepended clones)
  let autoPlayInterval = null;
  const autoPlayDelay = 2500; // 2.5 seconds
  let isAnimating = false;
  let totalItems = galleryGrid.querySelectorAll('.gallery-item').length;

  // Get item width
  function getItemWidth() {
    return originalItems[0]?.offsetWidth || 0;
  }

  // Update total count after DOM changes
  function updateTotalCount() {
    totalItems = galleryGrid.querySelectorAll('.gallery-item').length;
  }

  // Scroll to a specific item index with optional instant behavior
  function scrollToIndex(index, instant = false) {
    const itemWidth = getItemWidth();
    if (itemWidth === 0) return;

    const scrollPosition = index * itemWidth;
    if (instant) {
      galleryGrid.style.scrollBehavior = 'auto';
    } else {
      galleryGrid.style.scrollBehavior = 'smooth';
    }

    galleryGrid.scrollTo({
      left: scrollPosition,
      behavior: instant ? 'auto' : 'smooth'
    });
    currentIndex = index;

    if (instant) {
      setTimeout(() => {
        galleryGrid.style.scrollBehavior = '';
      }, 50);
    }
  }

  function startAutoPlay() {
    if (autoPlayInterval) clearInterval(autoPlayInterval);
    autoPlayInterval = setInterval(() => {
      if (isAnimating) return;

      isAnimating = true;

      // If we are at the last original item, smooth scroll to the first append clone,
      // then instantly reset back to the first original item.
      if (currentIndex === 2 * totalOriginalItems - 1) {
        scrollToIndex(currentIndex + 1, false);
        setTimeout(() => {
          scrollToIndex(totalOriginalItems, true);
          isAnimating = false;
        }, 300);
      } else {
        // Normal smooth scroll to next item
        scrollToIndex(currentIndex + 1, false);
        setTimeout(() => {
          isAnimating = false;
        }, 300);
      }
    }, autoPlayDelay);
  }

  function stopAutoPlay() {
    if (autoPlayInterval) {
      clearInterval(autoPlayInterval);
      autoPlayInterval = null;
    }
  }

  // Initial scroll to show first original item (instant)
  scrollToIndex(totalOriginalItems, true);

  // Handle swipe/touch navigation
  let touchStartX = 0;
  let touchStartTime = 0;

  galleryGrid.addEventListener('touchstart', (e) => {
    touchStartX = e.touches[0].clientX;
    touchStartTime = e.timeStamp;
    stopAutoPlay();
  }, { passive: true });

  galleryGrid.addEventListener('touchend', (e) => {
    if (isAnimating) return;

    const touchEndX = e.changedTouches[0].clientX;
    const touchEndTime = e.timeStamp;
    const deltaX = touchStartX - touchEndX;
    const deltaTime = touchEndTime - touchStartTime;
    const velocity = Math.abs(deltaX / deltaTime);
    const threshold = velocity > 0.3 || Math.abs(deltaX) > 30;

    // Only allow forward navigation (deltaX > 0 means swipe-left)
    if (threshold && deltaX > 0) {
      isAnimating = true;
      if (currentIndex === 2 * totalOriginalItems - 1) {
        scrollToIndex(currentIndex + 1, false);
        setTimeout(() => {
          scrollToIndex(totalOriginalItems, true);
          isAnimating = false;
          startAutoPlay();
        }, 300);
      } else {
        scrollToIndex(currentIndex + 1, false);
        setTimeout(() => {
          isAnimating = false;
          startAutoPlay();
        }, 300);
      }
      return;
    }

    // Resume auto-play if no navigation happened
    setTimeout(startAutoPlay, 5000);
  }, { passive: true });

  // Handle resize
  window.addEventListener('resize', () => {
    if (isMobile()) {
      // Reset on resize - rebuild structure
      updateTotalCount();
      galleryGrid.scrollLeft = currentIndex * getItemWidth();
    }
  });

  // Handle viewport changes
  window.matchMedia('(max-width: 768px)').addEventListener('change', (e) => {
    if (e.matches) {
      // Switch to mobile
      updateTotalCount();
      galleryGrid.scrollLeft = totalOriginalItems * getItemWidth();
      currentIndex = totalOriginalItems;
      startAutoPlay();
    } else {
      // Switch to desktop
      stopAutoPlay();
      // Remove cloned items when switching to desktop
      originalItems.forEach(item => item.remove());
      galleryGrid.scrollLeft = 0;
      location.reload();
    }
  });

  // Start auto-play
  startAutoPlay();
})();

// Mobile carousel navigation for Goals, Benefits, Training & Activities, Key Activities
(function () {
  const isMobile = () => window.matchMedia('(max-width: 768px)').matches;

  function setupCarousel(container, itemSelector, prevBtnId, nextBtnId) {
    if (!container) return;
    const prevBtn = document.getElementById(prevBtnId);
    const nextBtn = document.getElementById(nextBtnId);
    if (!prevBtn || !nextBtn) return;

    const getItems = () => Array.from(container.querySelectorAll(itemSelector));

    function updateButtons() {
      const items = getItems();
      if (!items.length) {
        prevBtn.classList.add('disabled');
        nextBtn.classList.add('disabled');
        return;
      }
      const maxScroll = container.scrollWidth - container.clientWidth;
      const atStart = container.scrollLeft <= 2;
      const atEnd = container.scrollLeft >= maxScroll - 2;
      prevBtn.classList.toggle('disabled', atStart);
      nextBtn.classList.toggle('disabled', atEnd);
    }

    function step(direction) {
      if (!isMobile()) return;
      const items = getItems();
      if (!items.length) return;
      const cardWidth = items[0].offsetWidth || container.clientWidth;
      const gap = 14;
      const amount = cardWidth + gap;
      container.scrollBy({ left: direction * amount, behavior: 'smooth' });
    }

    prevBtn.addEventListener('click', (e) => { e.preventDefault(); step(-1); });
    nextBtn.addEventListener('click', (e) => { e.preventDefault(); step(1); });

    container.addEventListener('scroll', updateButtons, { passive: true });
    window.addEventListener('resize', updateButtons);
    updateButtons();
  }

  setupCarousel(document.querySelector('.goals-grid'), '.goal-card', 'prevGoals', 'nextGoals');
  setupCarousel(document.querySelector('.benefits-grid'), '.benefit-card', 'prevBenefits', 'nextBenefits');
  setupCarousel(document.querySelector('.grid-3'), '.card.image-card', 'prevGrid3', 'nextGrid3');
  setupCarousel(document.querySelector('.activities-grid'), '.activity-card', 'prevActivities', 'nextActivities');
})();