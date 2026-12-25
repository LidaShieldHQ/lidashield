(()=>{const $=id=>document.getElementById(id);
// 3D Interactive Starfield with Idle Animation
// ============================================================

function createStarfield3D(){
  const container = $("starsContainer");
  const starCount = 150;
  const width = window.innerWidth;
  const height = window.innerHeight;
  
  const stars = [];
  
  for(let i = 0; i < starCount; i++){
    const star = document.createElement("div");
    star.className = "star-3d";
    
    const x = Math.random() * width;
    const y = Math.random() * height;
    const z = Math.random() * 1000 - 500;
    
    star.style.left = x + "px";
    star.style.top = y + "px";
    star.style.transform = `translateZ(${z}px)`;
    
    container.appendChild(star);
    
    stars.push({
      element: star,
      x: x,
      y: y,
      z: z,
      vx: (Math.random() - 0.5) * 0.5,
      vy: (Math.random() - 0.5) * 0.5,
      vz: (Math.random() - 0.5) * 2
    });
  }
  
  let mouseX = width / 2;
  let mouseY = height / 2;
  let targetRotX = 0;
  let targetRotY = 0;
  let rotX = 0;
  let rotY = 0;
  let time = 0;
  
  // Idle animation: gentle continuous rotation
  function updateIdleRotation(){
    time += 0.003;
    targetRotX = Math.sin(time) * 8;
    targetRotY = Math.cos(time * 0.7) * 12;
  }
  
  document.addEventListener("mousemove", (e) => {
    mouseX = e.clientX;
    mouseY = e.clientY;
    
    // Blend mouse direction into the target
    const mouseRotY = (mouseX / width - 0.5) * 20;
    const mouseRotX = (mouseY / height - 0.5) * -20;
    
    targetRotY = mouseRotY;
    targetRotX = mouseRotX;
  });
  
  function animate(){
    // Always update idle rotation
    updateIdleRotation();
    
    // Smooth interpolation - always rotating
    rotX += (targetRotX - rotX) * 0.08;
    rotY += (targetRotY - rotY) * 0.08;
    
    const starsContainer = $("starsContainer");
    starsContainer.style.transform = `rotateX(${rotX}deg) rotateY(${rotY}deg)`;
    
    requestAnimationFrame(animate);
  }
  
  animate();
}

createStarfield3D();
})();
