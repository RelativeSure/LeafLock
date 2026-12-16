import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

/** Joins class names and lets later Tailwind classes override earlier ones: cn('p-4', 'p-2') is 'p-2'. */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}
