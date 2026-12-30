// First-party macOS visual boundary. No engine, renderer or font library code.
#import <AppKit/AppKit.h>
#import <CoreText/CoreText.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <time.h>

#define COMMAND_CAP 4096
#define TEXT_CAP (128*1024)
#define INPUT_CAP 256
#define CLIP_CAP (64*1024)
typedef struct { int kind; float x,y,w,h,r,size; uint32_t color,offset,length; } Command;
static Command commands[COMMAND_CAP];
static char texts[TEXT_CAP], clipboard[CLIP_CAP+1];
static uint32_t characters[INPUT_CAP];
static unsigned command_count,text_count,char_count,char_read;
static unsigned char pressed[128],held[128];
static BOOL closing,ready,render_failed,input_failed,mouse_pressed,surface_failed,capture_busy;
static uint32_t background=0xff22180e;
static int fps=60;
static NSWindow *window;
static NSView *canvas;
static NSAutoreleasePool *frame_pool;
static double last_frame;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec+t.tv_nsec/1e9; }
static void rejectInput(void) { input_failed=YES; memset(pressed,0,sizeof pressed); memset(held,0,sizeof held); char_count=char_read=0; mouse_pressed=NO; clipboard[0]=0; }
static NSColor *color(uint32_t c) { return [NSColor colorWithSRGBRed:(c&255)/255.0 green:((c>>8)&255)/255.0 blue:((c>>16)&255)/255.0 alpha:(c>>24)/255.0]; }
static NSFont *font(float size) { return [NSFont systemFontOfSize:MAX(1,MIN(size,256))]; }
static NSDictionary *attributes(float size,uint32_t c) { return @{NSFontAttributeName:font(size),NSForegroundColorAttributeName:color(c)}; }
static void textDraw(NSString *s,float x,float y,float size,uint32_t c) { [s drawAtPoint:NSMakePoint(x,y) withAttributes:attributes(size,c)]; }
static void appendText(NSString *s) {
    if(input_failed) return;
    uint32_t pending[INPUT_CAP]; unsigned count=0;
    for(NSUInteger i=0;i<s.length;i++) {
        unichar c=[s characterAtIndex:i]; uint32_t cp=c;
        if(CFStringIsSurrogateHighCharacter(c)) {
            if(i+1>=s.length || !CFStringIsSurrogateLowCharacter([s characterAtIndex:i+1])) { rejectInput(); return; }
            cp=CFStringGetLongCharacterForSurrogatePair(c,[s characterAtIndex:++i]);
        } else if(CFStringIsSurrogateLowCharacter(c)) { rejectInput(); return; }
        if(cp<32 || cp==127 || (cp>=0xf700 && cp<=0xf8ff)) continue;
        if(count==INPUT_CAP || count>=INPUT_CAP-char_count) { rejectInput(); return; }
        pending[count++]=cp;
    }
    memcpy(characters+char_count,pending,count*sizeof(uint32_t)); char_count+=count;
}
@interface RuralCanvas : NSView <NSWindowDelegate,NSTextInputClient> {
    NSMutableAttributedString *marked;
}
@end
@implementation RuralCanvas
- (BOOL)isFlipped { return YES; }
- (BOOL)acceptsFirstResponder { return YES; }
- (BOOL)windowShouldClose:(NSWindow *)sender { (void)sender; closing=YES; return NO; }
- (NSSize)windowWillResize:(NSWindow *)sender toSize:(NSSize)proposed {
    NSRect content=[sender contentRectForFrameRect:NSMakeRect(0,0,proposed.width,proposed.height)];
    double scale=sender.backingScaleFactor;
    double width=ceil(content.size.width*scale),height=ceil(content.size.height*scale);
    if(content.size.width>4096 || content.size.height>4096 || width<=0 || height<=0 ||
       !isfinite(width) || !isfinite(height) || width>16777216.0/height) {
        surface_failed=YES; [canvas setNeedsDisplay:YES]; return sender.frame.size;
    }
    surface_failed=NO; return proposed;
}
- (void)keyDown:(NSEvent *)event { if(!input_failed) [self interpretKeyEvents:@[event]]; }
- (void)insertText:(id)value replacementRange:(NSRange)range {
    (void)range; NSString *s=[value isKindOfClass:[NSAttributedString class]] ? [value string] : value;
    appendText(s); [self unmarkText];
}
- (void)doCommandBySelector:(SEL)selector { (void)selector; }
- (void)setMarkedText:(id)value selectedRange:(NSRange)selected replacementRange:(NSRange)replacement {
    (void)selected; (void)replacement;
    NSString *s=[value isKindOfClass:[NSAttributedString class]] ? [value string] : value;
    if(s.length>INPUT_CAP) { rejectInput(); [self unmarkText]; return; }
    [marked release]; marked=[[NSMutableAttributedString alloc] initWithString:s];
}
- (void)unmarkText { [marked release]; marked=nil; }
- (BOOL)hasMarkedText { return marked.length>0; }
- (NSRange)markedRange { return marked.length ? NSMakeRange(0,marked.length) : NSMakeRange(NSNotFound,0); }
- (NSRange)selectedRange { return NSMakeRange(0,0); }
- (NSArray *)validAttributesForMarkedText { return @[]; }
- (NSAttributedString *)attributedSubstringForProposedRange:(NSRange)range actualRange:(NSRangePointer)actual { (void)range; if(actual)*actual=NSMakeRange(NSNotFound,0); return nil; }
- (NSUInteger)characterIndexForPoint:(NSPoint)point { (void)point; return NSNotFound; }
- (NSRect)firstRectForCharacterRange:(NSRange)range actualRange:(NSRangePointer)actual {
    if(actual)*actual=range;
    return [window convertRectToScreen:[self convertRect:NSMakeRect(40,40,1,20) toView:nil]];
}
- (void)dealloc { [marked release]; [super dealloc]; }
- (void)drawRect:(NSRect)dirty {
    (void)dirty; [color(background) setFill]; NSRectFill(self.bounds);
    NSRect backing=[self convertRectToBacking:self.bounds];
    if(backing.size.height<=0 || backing.size.width>16777216.0/backing.size.height)surface_failed=YES;
    if(!render_failed && !surface_failed) for(unsigned i=0;i<command_count;i++) {
        Command c=commands[i]; NSRect rect=NSMakeRect(c.x,c.y,c.w,c.h);
        if(c.kind==3) {
            NSString *s=[[[NSString alloc] initWithBytes:texts+c.offset length:c.length encoding:NSUTF8StringEncoding] autorelease];
            if(s)textDraw(s,c.x,c.y,c.size,c.color);
        } else {
            [color(c.color) setFill];
            if(c.kind==2) [[NSBezierPath bezierPathWithOvalInRect:rect] fill];
            else if(c.kind==1) [[NSBezierPath bezierPathWithRoundedRect:rect xRadius:c.r yRadius:c.r] fill];
            else NSRectFill(rect);
        }
    }
    if(render_failed || input_failed || surface_failed) {
        [[NSColor colorWithSRGBRed:.35 green:.05 blue:.05 alpha:1] setFill];
        NSRectFill(NSMakeRect(0,0,self.bounds.size.width,34));
        textDraw(surface_failed ? @"Window/capture capacity exceeded; operation refused." : render_failed ? @"Frame capacity exceeded; drawing refused." : @"Input capacity exceeded; entire input frame refused.",12,6,17,0xffffffff);
    }
    if(marked.length) textDraw(marked.string,40,self.bounds.size.height-60,18,0xffffffff);
}
@end

int rural_ui_open(int width,int height,const char *title) {
    if(![NSThread isMainThread] || ready || width<=0 || height<=0) return 0;
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    [NSApplication sharedApplication]; [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    NSString *name=[NSString stringWithUTF8String:title];
    if(!name) { [pool drain]; return 0; }
    window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,width,height) styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable backing:NSBackingStoreBuffered defer:NO];
    [window setReleasedWhenClosed:NO]; [window setTitle:name];
    [window setContentMaxSize:NSMakeSize(4096,4096)];
    NSRect initial=[window convertRectToBacking:NSMakeRect(0,0,width,height)];
    if(width>4096 || height>4096 || initial.size.height<=0 || initial.size.width>16777216.0/initial.size.height) {
        [window close];[window release];window=nil;[pool drain];return 0;
    }
    RuralCanvas *view=[[RuralCanvas alloc] initWithFrame:NSMakeRect(0,0,width,height)];
    [window setContentView:view]; [window setDelegate:view]; canvas=view; [view release];
    [window makeFirstResponder:canvas]; [window center]; [window makeKeyAndOrderFront:nil];
    [NSApp finishLaunching]; [NSApp activateIgnoringOtherApps:YES];
    closing=NO; ready=YES; command_count=text_count=char_count=char_read=0; last_frame=now();
    [pool drain]; return 1;
}
int rural_ui_ready(void) { return ready && [NSThread isMainThread]; }
void rural_ui_close(void) {
    if(![NSThread isMainThread]) return;
    [window setDelegate:nil]; [window close]; [window release]; window=nil; canvas=nil; ready=NO;
    if(frame_pool) { [frame_pool drain]; frame_pool=nil; }
    command_count=text_count=char_count=char_read=0;
}
void rural_ui_min_size(int w,int h) { [window setContentMinSize:NSMakeSize(MAX(w,1),MAX(h,1))]; }
void rural_ui_fps(int value) { fps=MAX(1,MIN(value,240)); }
int rural_ui_poll(void) {
    if(!ready || ![NSThread isMainThread]) return 1;
    if(frame_pool) [frame_pool drain]; frame_pool=[[NSAutoreleasePool alloc] init];
    memset(pressed,0,sizeof pressed); char_count=char_read=0; mouse_pressed=NO; input_failed=NO; clipboard[0]=0;
    unsigned events=0; NSEvent *event;
    while((event=[NSApp nextEventMatchingMask:NSEventMaskAny untilDate:[NSDate distantPast] inMode:NSDefaultRunLoopMode dequeue:YES])) {
        if(++events>INPUT_CAP) rejectInput();
        if(event.type==NSEventTypeKeyDown || event.type==NSEventTypeKeyUp) {
            unsigned key=event.keyCode;
            if(event.type==NSEventTypeKeyDown && key<128 && !input_failed) { if(!event.isARepeat)pressed[key]=1; held[key]=1; }
            if(event.type==NSEventTypeKeyUp && key<128) held[key]=0;
        }
        if(event.type==NSEventTypeLeftMouseDown && !input_failed)mouse_pressed=YES;
        if(event.type==NSEventTypeFlagsChanged) {
            held[55]=held[54]=(event.modifierFlags & NSEventModifierFlagCommand)!=0;
            held[59]=held[62]=(event.modifierFlags & NSEventModifierFlagControl)!=0;
        }
        [NSApp sendEvent:event];
        if(events>INPUT_CAP) break; // Remaining queued events stay for next frame.
    }
    if(!window.isKeyWindow) { memset(held,0,sizeof held); memset(pressed,0,sizeof pressed); mouse_pressed=NO; }
    if(!input_failed && pressed[9] && (held[55]||held[54]||held[59]||held[62])) {
        NSString *s=[[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];
        NSData *data=[s dataUsingEncoding:NSUTF8StringEncoding];
        if(data.length>CLIP_CAP || (s && !data)) rejectInput();
        else { if(data.length)memcpy(clipboard,data.bytes,data.length); clipboard[data.length]=0; }
    }
    return closing;
}
int rural_ui_key(int key,int down) { return ready && !input_failed && key>=0 && key<128 ? (down?held[key]:pressed[key]) : 0; }
uint32_t rural_ui_char(void) { return !input_failed && char_read<char_count ? characters[char_read++] : 0; }
float rural_ui_mouse(int axis) { NSPoint p=[canvas convertPoint:window.mouseLocationOutsideOfEventStream fromView:nil]; return axis?p.y:p.x; }
int rural_ui_mouse_pressed(void) { return !input_failed && mouse_pressed; }
int rural_ui_size(int axis) { return (int)(axis?canvas.bounds.size.height:canvas.bounds.size.width); }
const char *rural_ui_clipboard(void) { return clipboard; }
void rural_ui_begin(void) { command_count=text_count=0; render_failed=NO; }
void rural_ui_clear(uint32_t c) { background=c; }
static Command *newCommand(void) { if(render_failed)return NULL; if(command_count==COMMAND_CAP){render_failed=YES;return NULL;} return &commands[command_count++]; }
void rural_ui_shape(int kind,float x,float y,float w,float h,float r,uint32_t c) {
    if(!isfinite(x)||!isfinite(y)||!isfinite(w)||!isfinite(h)||!isfinite(r)||w<0||h<0) { render_failed=YES;return; }
    Command *cmd=newCommand(); if(cmd)*cmd=(Command){.kind=kind,.x=x,.y=y,.w=w,.h=h,.r=r,.color=c};
}
void rural_ui_text(const char *s,float x,float y,float size,uint32_t c) {
    if(render_failed)return;
    size_t length=strnlen(s,TEXT_CAP+1);
    if(length>TEXT_CAP-text_count || !isfinite(x)||!isfinite(y)||!isfinite(size)) { render_failed=YES;return; }
    NSString *valid=[[[NSString alloc] initWithBytes:s length:length encoding:NSUTF8StringEncoding] autorelease];
    if(!valid){render_failed=YES;return;}
    Command *cmd=newCommand(); if(!cmd)return;
    *cmd=(Command){.kind=3,.x=x,.y=y,.size=size,.color=c,.offset=text_count,.length=(uint32_t)length};
    memcpy(texts+text_count,s,length);text_count+=(unsigned)length;
}
float rural_ui_measure(const char *s,float size) {
    if(strnlen(s,TEXT_CAP+1)>TEXT_CAP)return INFINITY;
    NSString *text=[NSString stringWithUTF8String:s];
    return text ? [text sizeWithAttributes:attributes(size,0xffffffff)].width : INFINITY;
}
void rural_ui_end(void) {
    if(!ready)return;
    [canvas setNeedsDisplay:YES]; [canvas displayIfNeeded]; [window flushWindow];
    double remaining=1.0/fps-(now()-last_frame);
    if(remaining>0){struct timespec t={.tv_sec=(time_t)remaining,.tv_nsec=(long)((remaining-floor(remaining))*1e9)};nanosleep(&t,NULL);}
    last_frame=now();
}
void rural_ui_screenshot(const char *path) {
    if(!ready || ![NSThread isMainThread] || capture_busy)return;
    NSRect backing=[canvas convertRectToBacking:canvas.bounds];
    if(backing.size.height<=0 || backing.size.width>8388608.0/backing.size.height) {
        surface_failed=YES;[canvas setNeedsDisplay:YES];return;
    }
    NSString *name=[NSString stringWithUTF8String:path];if(!name)return;
    capture_busy=YES;
    NSBitmapImageRep *bitmap=[canvas bitmapImageRepForCachingDisplayInRect:canvas.bounds];
    if(!bitmap){surface_failed=YES;capture_busy=NO;return;}
    [canvas cacheDisplayInRect:canvas.bounds toBitmapImageRep:bitmap];
    NSData *png=[bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    // OS encoder storage is outside hard accounting; our write is prebounded.
    if(!png || png.length>64*1024*1024 || ![png writeToFile:name atomically:YES]) {
        surface_failed=YES;[canvas setNeedsDisplay:YES];
    }
    capture_busy=NO;
}

// Trusted offline test seam. Refuses an active window, never exposed by the UI
// or protocol. Uses exactly the production buffer admission functions.
int rural_ui_test_reset(void) {
    if(ready || ![NSThread isMainThread]) return 0;
    if(frame_pool)[frame_pool drain]; frame_pool=[[NSAutoreleasePool alloc] init];
    rural_ui_begin(); input_failed=NO; char_count=char_read=0;
    memset(pressed,0,sizeof pressed); memset(held,0,sizeof held); mouse_pressed=NO;
    return 1;
}
void rural_ui_test_end(void) { if(!ready && frame_pool){[frame_pool drain];frame_pool=nil;} }
int rural_ui_test_text(unsigned length) {
    if(ready || length>TEXT_CAP+1)return 0;
    char *s=malloc((size_t)length+1); if(!s)return 0;
    memset(s,'a',length); s[length]=0; rural_ui_text(s,0,0,16,0xffffffff); free(s); return 1;
}
int rural_ui_test_input(unsigned count) {
    if(ready || count>INPUT_CAP+1)return 0;
    pressed[36]=held[55]=1; mouse_pressed=YES;
    appendText([@"" stringByPaddingToLength:count withString:@"a" startingAtIndex:0]); return 1;
}
int rural_ui_test_unicode(void) { if(ready)return 0; appendText(@"č😀"); return 1; }
unsigned rural_ui_test_state(unsigned field) {
    switch(field) { case 0:return command_count;case 1:return text_count;case 2:return char_count;case 3:return render_failed;case 4:return input_failed;case 5:return pressed[36];case 6:return held[55];case 7:return mouse_pressed;default:return UINT32_MAX; }
}
