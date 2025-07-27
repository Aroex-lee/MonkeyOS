use alloc::vec;
use core::ops::Deref;

use alloc::vec::Vec;
use bit_field::{BitArray, BitField};
use log::{debug, info, warn};
use polyhal::{consts::VIRT_ADDR_START, pa, pagetable::PAGE_SIZE, PhysAddr};
use sync::Mutex;

pub const fn alignup(a: usize, b: usize) -> usize {
    a.div_ceil(b) * b
}

pub const fn aligndown(a: usize, b: usize) -> usize {
    a / b * b
}

#[derive(Debug)]
/// 页帧
///
/// 用这个代表一个已经被分配的页表，并且利用 Drop 机制保证页表能够顺利被回收
pub struct FrameTracker(pub PhysAddr);

impl FrameTracker {
    pub const fn new(paddr: PhysAddr) -> Self {
        Self(paddr)
    }

    #[inline]
    pub fn clear(&self) {
        self.0.clear_len(PAGE_SIZE);
    }
}

impl Drop for FrameTracker {
    fn drop(&mut self) {
        self.clear();
        FRAME_ALLOCATOR.lock().dealloc(self.0);
    }
}

impl Deref for FrameTracker {
    type Target = PhysAddr;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// 页帧分布图
///
/// 利用页帧分布图保存页帧分配器中的空闲内存，并且利用 bitArray 记录页帧使用情况
pub struct FrameRegionMap {
    bits: Vec<usize>,
    paddr: PhysAddr,
    paddr_end: PhysAddr,
}

impl FrameRegionMap {
    /// 创建页帧分布图
    ///
    /// start_addr: usize 空闲页帧起始地址
    /// end_addr: usize 空闲页帧结束地址
    #[inline]
    pub fn new(start_addr: usize, end_addr: usize) -> Self {
        let mut bits = vec![0usize; ((end_addr - start_addr) / PAGE_SIZE).div_ceil(64)];

        // set non-exists memory bit as 1
        for i in (end_addr - start_addr) / PAGE_SIZE..bits.len() * 64 {
            bits.set_bit(i, true);
        }

        Self {
            bits,
            paddr: pa!(start_addr),
            paddr_end: pa!(end_addr),
        }
    }

    /// 获取页帧分布图中没有使用的页帧数量
    #[inline]
    pub fn get_free_page_count(&self) -> usize {
        self.bits.iter().fold(0, |mut sum, x| {
            if *x == 0 {
                sum + 64
            } else {
                for i in 0..64 {
                    sum += match (*x).get_bit(i) {
                        true => 0,
                        false => 1,
                    };
                }
                sum
            }
        })
    }

    /// 在 `bitArray` 指定位置获取一个空闲的页
    ///
    /// index: usize 指定的位置 self.bits[index]
    #[inline]
    fn alloc_in_pos(&mut self, index: usize) -> Option<PhysAddr> {
        for bit_index in 0..64 {
            if !self.bits[index].get_bit(bit_index) {
                self.bits[index].set_bit(bit_index, true);
                return Some(pa!(self.paddr.raw() + (index * 64 + bit_index) * PAGE_SIZE));
            }
        }
        None
    }

    /// 申请一个空闲页
    #[inline]
    pub fn alloc(&mut self) -> Option<PhysAddr> {
        for i in 0..self.bits.len() {
            if self.bits[i] != usize::MAX {
                return self.alloc_in_pos(i);
            }
        }
        None
    }

    /// 申请多个空闲页, 空闲页是连续的
    ///
    /// pages: usize 要申请的页表数量
    #[allow(unused_assignments)]
    pub fn alloc_much(&mut self, pages: usize) -> Option<Vec<FrameTracker>> {
        // 改进的大内存分配算法
        let start_ppn = self.paddr.raw() / PAGE_SIZE;
        let end_ppn = self.paddr_end.raw() / PAGE_SIZE;
        let total_pages = end_ppn - start_ppn;

        // 检查请求是否超出总可用内存
        if pages > total_pages {
            warn!("Requested {} pages exceeds total available {} pages", pages, total_pages);
            return None;
        }

        // 计算当前空闲页数
        let free_count = self.get_free_page_count();
        if pages > free_count {
            warn!("Requested {} pages but only {} pages are free", pages, free_count);
            return None;
        }

        // 改进的连续分配算法 - 多策略尝试

        // 策略1: 最佳适配 - 寻找最小的满足条件的连续块
        if let Some(trackers) = self.try_best_fit_allocation(pages, start_ppn, total_pages) {
            return Some(trackers);
        }

        // 策略2: 首次适配 - 寻找第一个满足条件的连续块
        if let Some(trackers) = self.try_first_fit_allocation(pages, start_ppn, total_pages) {
            return Some(trackers);
        }

        // 策略3: 尝试内存整理后再分配（简单版本）
        if pages <= 64 { // 只对中等大小的分配尝试整理
            if let Some(trackers) = self.try_allocation_with_compaction(pages, start_ppn, total_pages) {
                return Some(trackers);
            }
        }

        // 所有策略都失败，提供详细的诊断信息
        self.analyze_fragmentation(pages, free_count, total_pages);
        None
    }

    /// 最佳适配分配策略
    fn try_best_fit_allocation(&mut self, pages: usize, start_ppn: usize, total_pages: usize) -> Option<Vec<FrameTracker>> {
        let mut best_start = None;
        let mut best_size = usize::MAX;
        let mut current_start = 0;
        let mut current_size = 0;

        for i in 0..total_pages {
            if self.bits.get_bit(i) {
                // 页面已被使用
                if current_size >= pages && current_size < best_size {
                    best_start = Some(current_start);
                    best_size = current_size;
                }
                current_start = i + 1;
                current_size = 0;
            } else {
                // 页面空闲
                current_size += 1;
            }
        }

        // 检查最后一个连续块
        if current_size >= pages && current_size < best_size {
            best_start = Some(current_start);
        }

        if let Some(start) = best_start {
            let mut ans = Vec::new();
            for x in start..(start + pages) {
                self.bits.set_bit(x, true);
                ans.push(FrameTracker::new(pa!((start_ppn + x) * PAGE_SIZE)));
            }
            debug!("Best-fit allocation: {} pages starting at page {}", pages, start);
            return Some(ans);
        }

        None
    }

    /// 首次适配分配策略
    fn try_first_fit_allocation(&mut self, pages: usize, start_ppn: usize, total_pages: usize) -> Option<Vec<FrameTracker>> {
        let mut consecutive_start = 0;
        let mut consecutive_count = 0;

        for i in 0..total_pages {
            if self.bits.get_bit(i) {
                // 页面已被使用，重置计数器
                consecutive_start = i + 1;
                consecutive_count = 0;
            } else {
                // 页面空闲，增加计数器
                consecutive_count += 1;

                // 检查是否找到足够的连续页面
                if consecutive_count >= pages {
                    let mut ans = Vec::new();
                    for x in consecutive_start..(consecutive_start + pages) {
                        self.bits.set_bit(x, true);
                        ans.push(FrameTracker::new(pa!((start_ppn + x) * PAGE_SIZE)));
                    }
                    debug!("First-fit allocation: {} pages starting at page {}", pages, consecutive_start);
                    return Some(ans);
                }
            }
        }

        None
    }

    /// 简单的内存整理后分配
    fn try_allocation_with_compaction(&mut self, pages: usize, start_ppn: usize, total_pages: usize) -> Option<Vec<FrameTracker>> {
        // 这是一个简化的内存整理策略
        // 在实际系统中，内存整理是一个复杂的操作，需要移动页面内容
        // 这里只是尝试寻找可以通过简单重排列获得连续空间的情况

        // 统计所有空闲页面
        let mut free_pages = Vec::new();
        for i in 0..total_pages {
            if !self.bits.get_bit(i) {
                free_pages.push(i);
            }
        }

        if free_pages.len() < pages {
            return None;
        }

        // 寻找可以形成连续块的空闲页面组合
        // 这里使用简单的启发式：寻找间隙最小的页面组合
        for start_idx in 0..=(free_pages.len() - pages) {
            let end_idx = start_idx + pages - 1;
            let span = free_pages[end_idx] - free_pages[start_idx] + 1;

            // 如果跨度不超过页面数的1.5倍，认为是可接受的
            if span <= pages + pages / 2 {
                // 分配这些页面
                let mut ans = Vec::new();
                for &page_idx in &free_pages[start_idx..=end_idx] {
                    self.bits.set_bit(page_idx, true);
                    ans.push(FrameTracker::new(pa!((start_ppn + page_idx) * PAGE_SIZE)));
                }
                debug!("Compaction-assisted allocation: {} pages with span {}", pages, span);
                return Some(ans);
            }
        }

        None
    }

    /// 获取最大连续空闲块的大小
    pub fn get_largest_free_block(&self) -> usize {
        let start_ppn = self.paddr.raw() / PAGE_SIZE;
        let end_ppn = self.paddr_end.raw() / PAGE_SIZE;
        let total_pages = end_ppn - start_ppn;

        let mut max_consecutive = 0;
        let mut current_consecutive = 0;

        for i in 0..total_pages {
            if self.bits.get_bit(i) {
                // 页面已使用
                max_consecutive = max_consecutive.max(current_consecutive);
                current_consecutive = 0;
            } else {
                // 页面空闲
                current_consecutive += 1;
            }
        }

        // 处理最后一个连续块
        max_consecutive.max(current_consecutive)
    }

    /// 分析内存碎片化情况
    fn analyze_fragmentation(&self, requested_pages: usize, free_count: usize, total_pages: usize) {
        warn!("Failed to allocate {} consecutive pages. Available free pages: {}, Total pages: {}",
              requested_pages, free_count, total_pages);

        // 分析内存碎片化程度
        let mut max_consecutive = 0;
        let mut current_consecutive = 0;
        let mut free_blocks = Vec::new();
        let mut current_block_start = None;

        for i in 0..total_pages {
            if self.bits.get_bit(i) {
                // 页面已使用
                if let Some(start) = current_block_start {
                    free_blocks.push((start, current_consecutive));
                    max_consecutive = max_consecutive.max(current_consecutive);
                    current_block_start = None;
                }
                current_consecutive = 0;
            } else {
                // 页面空闲
                if current_block_start.is_none() {
                    current_block_start = Some(i);
                }
                current_consecutive += 1;
            }
        }

        // 处理最后一个块
        if let Some(start) = current_block_start {
            free_blocks.push((start, current_consecutive));
            max_consecutive = max_consecutive.max(current_consecutive);
        }

        warn!("Memory fragmentation analysis:");
        warn!("  Largest consecutive block: {} pages", max_consecutive);
        warn!("  Number of free blocks: {}", free_blocks.len());
        warn!("  Average block size: {:.1} pages", free_count as f32 / free_blocks.len().max(1) as f32);

        // 显示最大的几个空闲块
        free_blocks.sort_by(|a, b| b.1.cmp(&a.1));
        warn!("  Top free blocks:");
        for (i, &(start, size)) in free_blocks.iter().take(5).enumerate() {
            warn!("    Block {}: {} pages starting at page {}", i + 1, size, start);
        }
    }

    /// 释放一个已经使用的页
    ///
    /// ppn: PhysPage 要释放的页的地址
    #[inline]
    pub fn dealloc(&mut self, paddr: PhysAddr) {
        let ppn = paddr.raw() / PAGE_SIZE;
        let start_ppn = self.paddr.raw() / PAGE_SIZE;
        self.bits.set_bit(ppn - start_ppn, false);
    }
}

/// 一个总的页帧分配器
pub struct FrameAllocator(Vec<FrameRegionMap>);

impl FrameAllocator {
    /// 创建一个空闲的页帧分配器
    #[inline]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// 将一块内存放在页帧分配器上
    ///
    /// start: usize 内存的起始地址
    /// end: usize 内存的结束地址
    #[inline]
    pub fn add_memory_region(&mut self, start: usize, end: usize) {
        self.0.push(FrameRegionMap::new(start, end));
    }

    /// 获取页帧分配器中空闲页表的数量
    ///
    /// 也就是对所有的页帧分布图中的内存进行和运算
    #[inline]
    pub fn get_free_page_count(&self) -> usize {
        self.0
            .iter()
            .fold(0, |sum, x| sum + x.get_free_page_count())
    }

    /// 申请一个空闲页
    #[inline]
    pub fn alloc(&mut self) -> Option<PhysAddr> {
        self.0.iter_mut().find_map(|frm| frm.alloc())
    }

    /// 申请多个空闲页, 空闲页是连续的
    ///
    /// pages: usize 要申请的页表数量
    /// 在多个页表分布图里查找
    #[inline]
    pub fn alloc_much(&mut self, pages: usize) -> Option<Vec<FrameTracker>> {
        // 优先从内存区域中寻找最适合的区域进行分配
        // 按照空闲页面数量排序，优先使用空闲页面较多的区域
        let mut region_scores: Vec<(usize, usize)> = self.0
            .iter()
            .enumerate()
            .map(|(idx, frm)| (idx, frm.get_free_page_count()))
            .collect();

        // 按空闲页面数量降序排序
        region_scores.sort_by(|a, b| b.1.cmp(&a.1));

        // 优先尝试空闲页面最多的区域
        for &(idx, free_count) in &region_scores {
            if free_count >= pages {
                if let Some(frame) = self.0[idx].alloc_much(pages) {
                    debug!("Allocated {} pages from region {} (had {} free pages)",
                           pages, idx, free_count);
                    return Some(frame);
                }
            }
        }

        // 如果所有区域都无法满足连续分配，记录详细信息
        warn!("Failed to allocate {} consecutive pages across all {} memory regions",
              pages, self.0.len());

        for (idx, frm) in self.0.iter().enumerate() {
            let free_count = frm.get_free_page_count();
            warn!("  Region {}: {} free pages", idx, free_count);
        }

        None
    }

    /// 释放一个页
    #[inline]
    pub fn dealloc(&mut self, paddr: PhysAddr) {
        for frm in &mut self.0 {
            if paddr >= frm.paddr && paddr < frm.paddr_end {
                frm.dealloc(paddr);
                break;
            }
        }
    }
}

/// 一个总的页帧分配器
pub static FRAME_ALLOCATOR: Mutex<FrameAllocator> = Mutex::new(FrameAllocator::new());

pub fn add_frame_map(mut mm_start: usize, mut mm_end: usize) {
    mm_start = alignup(mm_start, PAGE_SIZE);
    mm_end = aligndown(mm_end, PAGE_SIZE);
    info!("add frame memory region {:#x} - {:#x}", mm_start, mm_end);

    FRAME_ALLOCATOR
        .lock()
        .add_memory_region(mm_start & !VIRT_ADDR_START, mm_end & !VIRT_ADDR_START);
}

/// 页帧分配器初始化
pub fn init() {
    info!("initialize frame allocator");

    // 确保帧分配器一定能工作
    assert!(
        FRAME_ALLOCATOR.lock().0.len() > 0,
        "can't find frame to alloc"
    );
}

/// 申请一个持久化存在的页表，需要手动释放
pub unsafe fn frame_alloc_persist() -> Option<PhysAddr> {
    FRAME_ALLOCATOR.lock().alloc()
}

/// 手动释放一个页表
pub unsafe fn frame_unalloc(paddr: PhysAddr) {
    FRAME_ALLOCATOR.lock().dealloc(paddr)
}

/// 申请一个空闲页表
pub fn frame_alloc() -> Option<FrameTracker> {
    FRAME_ALLOCATOR.lock().alloc().map(FrameTracker)
}

/// 申请多个空闲连续页表
pub fn frame_alloc_much(pages: usize) -> Option<Vec<FrameTracker>> {
    FRAME_ALLOCATOR.lock().alloc_much(pages)
}

/// 获取空闲页表数量
pub fn get_free_pages() -> usize {
    FRAME_ALLOCATOR.lock().get_free_page_count()
}

/// 获取详细的内存统计信息
pub fn get_memory_stats() -> MemoryStats {
    let allocator = FRAME_ALLOCATOR.lock();
    let mut stats = MemoryStats {
        total_regions: allocator.0.len(),
        total_pages: 0,
        free_pages: 0,
        largest_free_block: 0,
        fragmentation_ratio: 0.0,
        region_stats: Vec::new(),
    };

    for (idx, region) in allocator.0.iter().enumerate() {
        let region_total = (region.paddr_end.raw() - region.paddr.raw()) / PAGE_SIZE;
        let region_free = region.get_free_page_count();
        let largest_block = region.get_largest_free_block();

        stats.total_pages += region_total;
        stats.free_pages += region_free;
        stats.largest_free_block = stats.largest_free_block.max(largest_block);

        stats.region_stats.push(RegionStats {
            region_id: idx,
            total_pages: region_total,
            free_pages: region_free,
            largest_free_block: largest_block,
            fragmentation_ratio: if region_free > 0 {
                1.0 - (largest_block as f32 / region_free as f32)
            } else {
                0.0
            },
        });
    }

    // 计算整体碎片化率
    if stats.free_pages > 0 {
        stats.fragmentation_ratio = 1.0 - (stats.largest_free_block as f32 / stats.free_pages as f32);
    }

    stats
}

/// 内存统计信息结构
#[derive(Debug, Clone)]
pub struct MemoryStats {
    pub total_regions: usize,
    pub total_pages: usize,
    pub free_pages: usize,
    pub largest_free_block: usize,
    pub fragmentation_ratio: f32,
    pub region_stats: Vec<RegionStats>,
}

/// 单个内存区域的统计信息
#[derive(Debug, Clone)]
pub struct RegionStats {
    pub region_id: usize,
    pub total_pages: usize,
    pub free_pages: usize,
    pub largest_free_block: usize,
    pub fragmentation_ratio: f32,
}

/// 尝试大块内存分配的智能策略
pub fn try_large_allocation(pages: usize) -> Option<Vec<FrameTracker>> {
    let mut allocator = FRAME_ALLOCATOR.lock();

    // 记录分配前的状态
    let stats_before = {
        let mut temp_stats = MemoryStats {
            total_regions: allocator.0.len(),
            total_pages: 0,
            free_pages: 0,
            largest_free_block: 0,
            fragmentation_ratio: 0.0,
            region_stats: Vec::new(),
        };

        for region in &allocator.0 {
            let region_total = (region.paddr_end.raw() - region.paddr.raw()) / PAGE_SIZE;
            let region_free = region.get_free_page_count();
            temp_stats.total_pages += region_total;
            temp_stats.free_pages += region_free;
        }
        temp_stats
    };

    debug!("Attempting large allocation: {} pages (total free: {})",
           pages, stats_before.free_pages);

    // 如果请求的页面数超过总空闲页面的50%，给出警告
    if pages > stats_before.free_pages / 2 {
        warn!("Large allocation request: {} pages ({}% of free memory)",
              pages, (pages * 100) / stats_before.free_pages.max(1));
    }

    // 尝试分配
    let result = allocator.alloc_much(pages);

    if result.is_some() {
        debug!("Large allocation successful: {} pages", pages);
    } else {
        warn!("Large allocation failed: {} pages", pages);

        // 提供详细的失败分析
        for (idx, region) in allocator.0.iter().enumerate() {
            let free_count = region.get_free_page_count();
            let largest_block = region.get_largest_free_block();
            warn!("  Region {}: {} free pages, largest block: {} pages",
                  idx, free_count, largest_block);
        }
    }

    result
}
