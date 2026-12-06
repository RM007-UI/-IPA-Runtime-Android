package dev.mina.iparuntime;

import android.content.Context;
import android.graphics.Color;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.TextView;

/**
 * Small UIKit-shaped Android view bridge.
 * It implements a few basic view and control operations only; it is not Apple's UIKit.
 */
final class UIKitCompat {
    static final int UIControlStateNormal = 0;
    static final int UIControlEventTouchUpInside = 1 << 6;

    private final Context context;

    UIKitCompat(Context context) {
        if (context == null) throw new IllegalArgumentException("Android context is required");
        this.context = context;
    }

    UIView newView() { return new UIView(context); }
    UILabel newLabel() { return new UILabel(context); }
    UIButton newButton() { return new UIButton(context); }

    static final class CGRect {
        final float x, y, width, height;
        CGRect(float x, float y, float width, float height) {
            if (!Float.isFinite(x) || !Float.isFinite(y)
                    || !Float.isFinite(width) || !Float.isFinite(height)
                    || width < 0 || height < 0) {
                throw new IllegalArgumentException("CGRect contains invalid coordinates");
            }
            this.x = x; this.y = y; this.width = width; this.height = height;
        }
    }

    static class UIView {
        final View nativeView;
        CGRect frame = new CGRect(0, 0, 0, 0);

        UIView(Context context) { this(new FrameLayout(context)); }
        UIView(View nativeView) { this.nativeView = nativeView; }

        View androidView() { return nativeView; }

        void setFrame(CGRect value) {
            if (value == null) throw new IllegalArgumentException("frame is required");
            frame = value;
            ViewGroup.LayoutParams raw = nativeView.getLayoutParams();
            FrameLayout.LayoutParams params;
            if (raw instanceof FrameLayout.LayoutParams) params = (FrameLayout.LayoutParams) raw;
            else params = new FrameLayout.LayoutParams(px(value.width), px(value.height));
            params.width = px(value.width);
            params.height = px(value.height);
            params.leftMargin = px(value.x);
            params.topMargin = px(value.y);
            nativeView.setLayoutParams(params);
        }

        CGRect frame() { return frame; }

        void addSubview(UIView child) {
            if (child == null) throw new IllegalArgumentException("subview is required");
            if (!(nativeView instanceof ViewGroup))
                throw new IllegalStateException("this UIKit view cannot contain subviews");
            View oldParent = (View) child.nativeView.getParent();
            if (oldParent instanceof ViewGroup) ((ViewGroup) oldParent).removeView(child.nativeView);
            FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(
                    Math.max(1, px(child.frame.width)), Math.max(1, px(child.frame.height)));
            params.leftMargin = px(child.frame.x);
            params.topMargin = px(child.frame.y);
            ((ViewGroup) nativeView).addView(child.nativeView, params);
        }

        void setBackgroundColor(int argb) { nativeView.setBackgroundColor(argb); }
        void setHidden(boolean hidden) { nativeView.setVisibility(hidden ? View.GONE : View.VISIBLE); }
        void setAlpha(float alpha) { nativeView.setAlpha(Math.max(0f, Math.min(1f, alpha))); }
        void setUserInteractionEnabled(boolean enabled) { nativeView.setEnabled(enabled); }

        private int px(float points) {
            return Math.round(points * contextDensity(nativeView));
        }

        private static float contextDensity(View view) {
            return view.getResources().getDisplayMetrics().density;
        }
    }

    static final class UILabel extends UIView {
        private final TextView label;

        UILabel(Context context) {
            this(new TextView(context));
        }
        private UILabel(TextView view) {
            super(view);
            label = view;
            label.setTextColor(Color.BLACK);
        }

        void setText(String value) { label.setText(value == null ? "" : value); }
        String text() { return label.getText().toString(); }
        void setTextColor(int argb) { label.setTextColor(argb); }
        void setFontSize(float points) {
            if (!Float.isFinite(points) || points <= 0 || points > 256)
                throw new IllegalArgumentException("font size outside supported range");
            label.setTextSize(points);
        }
        void setNumberOfLines(int lines) {
            if (lines < 0 || lines > 1000) throw new IllegalArgumentException("invalid line count");
            label.setMaxLines(lines == 0 ? Integer.MAX_VALUE : lines);
        }
    }

    static final class UIButton extends UIView {
        interface Action { void invoke(UIButton sender); }

        private final Button button;
        private Action action;

        UIButton(Context context) { this(new Button(context)); }
        private UIButton(Button view) {
            super(view);
            button = view;
            button.setOnClickListener(v -> {
                if (action != null && button.isEnabled()) action.invoke(this);
            });
        }

        void setTitle(String value, int state) {
            if (state == UIControlStateNormal) button.setText(value == null ? "" : value);
        }
        String title() { return button.getText().toString(); }
        void setTitleColor(int argb, int state) {
            if (state == UIControlStateNormal) button.setTextColor(argb);
        }
        void setEnabled(boolean enabled) { button.setEnabled(enabled); }
        void addAction(Action value, int controlEvents) {
            if ((controlEvents & UIControlEventTouchUpInside) == 0)
                throw new IllegalArgumentException("only touch-up-inside is implemented");
            action = value;
        }
    }

    private UIKitCompat() { throw new AssertionError("use a Context constructor"); }
}
