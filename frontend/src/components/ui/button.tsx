import * as React from 'react';
import { Slot } from '@radix-ui/react-slot';
import { cva } from 'class-variance-authority';
import type { VariantProps } from 'class-variance-authority';
import { clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
const buttonVariants = cva('inline-flex items-center justify-center gap-2 rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-aegis-500 disabled:pointer-events-none disabled:opacity-50', {
    variants: {
        variant: { default: 'bg-aegis-600 text-white hover:bg-aegis-700', ghost: 'hover:bg-white/10', legacy: '' },
        size: { default: 'h-10 px-4 py-2', icon: 'h-10 w-10', legacy: '' },
    },
    defaultVariants: { variant: 'default', size: 'default' },
});
type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> & VariantProps<typeof buttonVariants> & { asChild?: boolean };
export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(({ className, variant, size, asChild = false, type = 'button', ...props }, ref) => {
    const Component = asChild ? Slot : 'button';
    return <Component type={type} className={twMerge(clsx(buttonVariants({ variant, size }), className))} ref={ref} {...props}/>;
});
Button.displayName = 'Button';
